/**
 * writing.gap documentation linter for AEP 2.9.0 conformance (CC-16).
 * Enforces reference policy AEP-Policy-System/reference/writing.gap.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";
import { writingRuleTable } from "../../admit/lib/writing-rules.mjs";


/** Resolve the Base Node kernel binary for the one compiled wall set. */
function resolveWritingKernel() {
  if (process.env.AEP_LATTICE_LOG_BIN) return process.env.AEP_LATTICE_LOG_BIN;
  const here = dirname(fileURLToPath(import.meta.url));
  const root = join(here, "../../..");
  for (const rel of [
    "rust/target/release/aep-lattice-log",
    "rust/target/debug/aep-lattice-log",
    "target/release/aep-lattice-log",
    "target/debug/aep-lattice-log",
  ]) {
    const candidate = join(root, rel);
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      continue;
    }
  }
  return "aep-lattice-log";
}

const DOC_WRITING_RULES = [
  "no_em_dashes",
  "no_en_dashes",
  "no_dash_substitutes",
  "no_minus_as_dash",
  "no_double_hyphen",
  "no_oxford_comma",
];

const SKIP_DIRS = new Set(["node_modules", ".git", "target", "dist", "build"]);

/** @typedef {{ file: string, line: number, rule: string, message: string, snippet: string }} Violation */

const COMPACT_DASH_RULE_IDS = new Set(["no_en_dashes", "no_minus_as_dash"]);
const SPACED_DASH_RULE_IDS = new Set(["no_em_dashes", "no_dash_substitutes"]);

/** Derive prose dash, Oxford comma and double-hyphen replacements from the one writing rule table. */
function buildFixTable() {
  const dashes = [];
  const oxfordPatterns = [];
  const doubleHyphenPatterns = [];
  for (const rule of writingRuleTable()) {
    if (SPACED_DASH_RULE_IDS.has(rule.id)) {
      for (const cp of rule.code_points ?? []) {
        dashes.push({ char: String.fromCodePoint(cp), replacement: " - " });
      }
      for (const pat of rule.patterns ?? []) {
        if (pat) dashes.push({ char: pat, replacement: " - " });
      }
    } else if (COMPACT_DASH_RULE_IDS.has(rule.id)) {
      for (const cp of rule.code_points ?? []) {
        dashes.push({ char: String.fromCodePoint(cp), replacement: "-" });
      }
      for (const pat of rule.patterns ?? []) {
        if (pat) dashes.push({ char: pat, replacement: "-" });
      }
    } else if (rule.id === "no_oxford_comma") {
      for (const pat of rule.patterns ?? []) {
        if (pat.startsWith(",")) oxfordPatterns.push({ pat, replacement: pat.slice(1) });
      }
    } else if (rule.id === "no_double_hyphen") {
      for (const pat of rule.patterns ?? []) {
        if (pat) doubleHyphenPatterns.push(pat);
      }
    }
  }
  return { dashes, oxfordPatterns, doubleHyphenPatterns };
}

const DEFAULT_GLOBS = [
  { ext: ".md", kind: "markdown" },
  { ext: ".json", kind: "json", under: "registry" },
];

/** Prompt block for agents that must follow writing.gap prose rules. */
export const WRITING_GAP_AGENT_RULES = `Writing conventions (writing.gap - mandatory for all human-readable text):
- Never use em-dashes, en-dashes or Unicode dash substitutes; use a plain hyphen (-) or rewrite the sentence.
- Never use double-hyphen ( -- ) as a sentence separator in prose; use hyphen (-) or rewrite.
- Never use Oxford commas: write "foo, bar and baz" not "foo, bar, and baz". Same rule for "or".
- Apply these rules to summaries, explanations, labels, warnings and string fields in JSON output.`;

/**
 * @param {string} root
 * @param {{ extensions?: Array<{ ext: string, kind: string, under?: string }> }} [options]
 */
/**
 * Top-level folders that ship, read from AEP-User-Experience/harness/shipped-roots.list.
 * The public conformance lint reads only these and every file at the tree root.
 * Returns null when the list is absent, which keeps the whole tree in scope.
 * @param {string} root
 */
function readShippedRoots(root) {
  const listPath = join(root, "AEP-User-Experience", "harness", "shipped-roots.list");
  if (!existsSync(listPath)) return null;
  const roots = new Set();
  for (const raw of readFileSync(listPath, "utf8").split("\n")) {
    const row = raw.trim();
    if (row.length === 0 || row.startsWith("#")) continue;
    roots.add(row);
  }
  return roots;
}

export function collectWritingGapFiles(root, options = {}) {
  const specs = options.extensions ?? DEFAULT_GLOBS;
  const files = [];
  const shipped = readShippedRoots(root);

  function walk(dir) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        if (shipped !== null && dir === root && !shipped.has(entry.name)) continue;
        walk(full);
        continue;
      }
      if (!entry.isFile()) continue;
      const rel = relative(root, full).replace(/\\/g, "/");
      for (const spec of specs) {
        if (!entry.name.endsWith(spec.ext)) continue;
        if (spec.under && !rel.startsWith(`${spec.under}/`)) continue;
        files.push({ path: full, rel, kind: spec.kind });
        break;
      }
    }
  }

  walk(root);
  return files.sort((a, b) => a.rel.localeCompare(b.rel));
}

/** @param {string} content */
export function stripMarkdownCode(content) {
  return content.replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]+`/g, "");
}

/** @param {string} line */
function isAllowedDoubleHyphenLine(line) {
  if (line.includes("-->")) return true;
  if (/^\s*---+\s*$/.test(line)) return true;
  if (/\d--\d/.test(line)) return true;
  if (/\bgit\b/.test(line) && /\bcheckout\b/.test(line) && line.includes(" -- ")) return true;
  if (/\bcargo\b/.test(line) && line.includes(" -- ")) return true;
  if (/\bnpm\b/.test(line) && line.includes(" -- ")) return true;
  if (/\bnode\b/.test(line) && line.includes(" -- ")) return true;
  return false;
}

/** @param {string} line */
function isTreeDiagramLine(line) {
  return /[├└│┌┐┘┬┴┤┼]/.test(line) || /^\s*[|`]/.test(line);
}

/** @param {string} line */
export function fixWritingGapProseLine(line) {
  if (isAllowedDoubleHyphenLine(line) || isTreeDiagramLine(line)) return line;
  const { dashes, oxfordPatterns, doubleHyphenPatterns } = buildFixTable();
  let out = line;
  for (const dash of dashes) {
    out = out.split(dash.char).join(dash.replacement);
  }
  for (const ox of oxfordPatterns) {
    out = out.split(ox.pat).join(ox.replacement);
  }
  if (!isAllowedDoubleHyphenLine(out)) {
    for (const dbl of doubleHyphenPatterns) {
      if (out.includes(dbl)) {
        out = out.split(dbl).join(" - ");
      }
    }
  }
  return out;
}

/** @param {string} text */
export function fixWritingGapProse(text) {
  return String(text ?? "")
    .split("\n")
    .map(fixWritingGapProseLine)
    .join("\n");
}

/**
 * Auto-correct writing.gap violations in agent output while preserving fenced code blocks.
 * @param {string} text
 */
export function enforceWritingGapText(text) {
  if (!text) return text;
  const parts = String(text).split(/(```[\s\S]*?```)/g);
  return parts.map((part) => (part.startsWith("```") ? part : fixWritingGapProse(part))).join("");
}

/**
 * Sanitize string fields on CCA ImplementationPlan objects.
 * @param {object} plan
 */
export function enforceWritingGapPlan(plan) {
  if (!plan || typeof plan !== "object") return plan;
  const next = { ...plan };
  if (typeof next.user_intent === "string") {
    next.user_intent = fixWritingGapProse(next.user_intent);
  }
  if (Array.isArray(next.warnings)) {
    next.warnings = next.warnings.map((w) => (typeof w === "string" ? fixWritingGapProse(w) : w));
  }
  if (Array.isArray(next.components)) {
    next.components = next.components.map((c) => ({
      ...c,
      reason: typeof c.reason === "string" ? fixWritingGapProse(c.reason) : c.reason,
    }));
  }
  if (next.topology && Array.isArray(next.topology.nodes)) {
    next.topology = {
      ...next.topology,
      nodes: next.topology.nodes.map((n) => ({
        ...n,
        label: typeof n.label === "string" ? fixWritingGapProse(n.label) : n.label,
      })),
    };
  }
  return next;
}

export function lintWritingGapContent(content, rel, kind = "markdown") {
  /** @type {Violation[]} */
  const violations = [];
  const prose = kind === "markdown" ? stripMarkdownCode(content) : content;
  const proseLines = prose.split("\n");
  let kernel;
  try {
    kernel = kernelWritingViolations(prose);
  } catch (err) {
    violations.push({
      file: rel,
      line: 0,
      rule: "epscom_kernel_unavailable",
      message: `writing rules need the Base Node kernel: ${err instanceof Error ? err.message : String(err)}`,
      snippet: "",
    });
    return violations;
  }
  /* The documentation lint owns the dash and comma rules of the family. The
   * decision comes from the one compiled set, and the wider kernel rules stay
   * with the kernel because markdown section syntax carries brackets. */
  for (const v of kernel) {
    if (!DOC_WRITING_RULES.includes(v.rule)) continue;
    const lineNumber = v.line ?? 0;
    const text = lineNumber > 0 && proseLines[lineNumber - 1] ? proseLines[lineNumber - 1].trim() : "";
    violations.push({
      file: rel,
      line: lineNumber,
      rule: v.rule ?? "writing",
      message: v.message ?? "writing rule closed",
      snippet: text.slice(0, 80),
    });
  }
  return violations;
}

/** Ask the Base Node kernel for the one compiled writing wall set. */
function kernelWritingViolations(text) {
  const bin = resolveWritingKernel();
  const out = execFileSync(bin, ["lint-writing"], {
    input: JSON.stringify({ text: String(text ?? "") }),
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
  }).trim();
  const parsed = JSON.parse(out);
  return parsed.violations ?? [];
}

/**
 * @param {string} root
 * @param {{ extensions?: Array<{ ext: string, kind: string, under?: string }> }} [options]
 * @returns {{ violations: Violation[], scanned: number }}
 */
export function lintWritingGapTree(root, options = {}) {
  const files = collectWritingGapFiles(root, options);
  /** @type {Violation[]} */
  const violations = [];
  for (const file of files) {
    let content;
    try {
      content = readFileSync(file.path, "utf8");
    } catch (err) {
      violations.push({
        file: file.rel,
        line: 0,
        rule: "read_error",
        message: `Could not read file: ${err instanceof Error ? err.message : String(err)}`,
        snippet: "",
      });
      continue;
    }
    violations.push(...lintWritingGapContent(content, file.rel, file.kind));
  }
  return { violations, scanned: files.length };
}

/**
 * @param {Violation[]} violations
 */
export function formatWritingGapReport(violations) {
  if (violations.length === 0) {
    return "PASS writing.gap: no documentation style violations.";
  }
  const lines = [`FAIL writing.gap: ${violations.length} violation(s):`];
  for (const v of violations.slice(0, 50)) {
    lines.push(`  ${v.file}:${v.line} [${v.rule}] ${v.message}`);
    if (v.snippet) lines.push(`    ${v.snippet}`);
  }
  if (violations.length > 50) {
    lines.push(`  ... and ${violations.length - 50} more`);
  }
  return lines.join("\n");
}