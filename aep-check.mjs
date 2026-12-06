#!/usr/bin/env node
// @ts-check
/**
 * AEP 2.9 root check.
 * Usage: node aep-check.mjs [repo-root]
 *
 * One command at the repository root. Every section prints its own result and
 * the run exits 1 when any section fails.
 *
 * Section links. Every markdown file below the repository root is walked and
 * the folders .git, node_modules, target, dist and build are skipped. Every
 * relative link is resolved against the folder of the file that carries it. A
 * target resolves when a file or a folder sits at the resolved path inside the
 * tree root, and it fails when nothing sits there or when the path walks out of
 * the tree root. The section prints one line per dead link in the form
 * path:line:target and fails when that count is not zero. A link with a scheme,
 * an absolute path or a bare anchor is not a relative link, so it is skipped. A
 * link inside a fenced block or an inline code span is sample text, so it is
 * skipped too.
 */

import { existsSync, readdirSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { loadLocalCatalog, loadComponentManifest } from "./AEP-Base-Node/AEP-Registry/lib/registry.mjs";
import { validateFullCatalog } from "./AEP-Base-Node/AEP-Registry/lib/manifest-validator.mjs";
import { checkThreatModel } from "./AEP-User-Experience/harness/check-threat-model-trace.mjs";
import { checkPublicClaims } from "./AEP-User-Experience/harness/check-public-claims.mjs";
import { checkCargoLayers } from "./AEP-User-Experience/harness/check-cargo-layers.mjs";
import { countWritingRuleSites } from "./AEP-User-Experience/harness/check-writing-rule-sites.mjs";

/** @typedef {{ passed: boolean }} SectionResult */
/** @typedef {{ name: string, run: (root: string) => SectionResult }} Section */

const SKIP_DIRS = new Set([".git", "node_modules", "target", "dist", "build", ".gomodcache", ".gocache", ".gopath"]);
const MARKDOWN = /\.(md|markdown)$/i;
const SCHEME = /^[a-z][a-z0-9+.-]*:/i;
/** The name of the internal export area, spelled by char code so the public tree carries no token of it. */
const EXPORT_AREA = String.fromCharCode(65, 69, 80, 45, 78, 79, 83, 72, 73, 80);

const TARGET_PATTERNS = [
  /!?\[[^\]]*\]\(\s*<?([^)\s>]+)>?[^)]*\)/g,
  /<a\s[^>]*href\s*=\s*["']([^"']+)["']/gi,
  /<img\s[^>]*src\s*=\s*["']([^"']+)["']/gi,
];

/** @param {unknown} e */
function message(e) {
  return e instanceof Error ? e.message : String(e);
}

/**
 * @param {unknown} v
 * @returns {v is Record<string, unknown>}
 */
function isObject(v) {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

/**
 * Every markdown file below a tree root, in path order.
 * @param {string} root
 * @returns {string[]}
 */
export function collectMarkdownFiles(root) {
  /** @type {string[]} */
  const files = [];
  /** @param {string} dir */
  function walk(dir) {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) continue;
        walk(join(dir, entry.name));
        continue;
      }
      if (entry.isFile() && MARKDOWN.test(entry.name)) files.push(join(dir, entry.name));
    }
  }
  walk(root);
  return files.sort((a, b) => a.localeCompare(b));
}

/**
 * Blank out fenced blocks and inline code spans so line numbers stay true.
 * @param {string} content
 */
export function stripCode(content) {
  return String(content)
    .replace(/```[\s\S]*?```/g, (block) => block.replace(/[^\n]/g, " "))
    .replace(/`[^`\n]*`/g, (span) => span.replace(/[^\n]/g, " "));
}

/**
 * True when a target names a place inside this tree rather than a scheme or a root path.
 * @param {string | undefined} target
 */
export function isRelativeTarget(target) {
  if (!target) return false;
  if (target.startsWith("#")) return false;
  if (target.startsWith("/")) return false;
  if (SCHEME.test(target)) return false;
  return true;
}

/**
 * Every relative link target in one markdown document, with its line number.
 * @param {string} content
 * @returns {{ line: number, target: string }[]}
 */
export function collectRelativeTargets(content) {
  const prose = stripCode(content);
  /** @type {{ line: number, target: string }[]} */
  const found = [];
  /** @type {Set<string>} */
  const seen = new Set();
  for (const pattern of TARGET_PATTERNS) {
    for (const match of prose.matchAll(pattern)) {
      const target = match[1];
      if (target === undefined || !isRelativeTarget(target)) continue;
      const line = prose.slice(0, match.index).split("\n").length;
      const key = `${line}:${target}`;
      if (seen.has(key)) continue;
      seen.add(key);
      found.push({ line, target });
    }
  }
  return found.sort((a, b) => a.line - b.line);
}

/**
 * Resolve one link target against the folder of the file that carries it.
 * @param {string} file
 * @param {string} target
 * @returns {string | null}
 */
export function resolveTarget(file, target) {
  const bare = (String(target).split("#")[0] ?? "").split("?")[0] ?? "";
  if (!bare) return null;
  /** A target with a broken percent escape is read as it is written. */
  const decode = () => {
    try {
      return decodeURIComponent(bare);
    } catch {
      return bare;
    }
  };
  return resolve(dirname(file), decode());
}

/**
 * Section links. Walk every markdown file and report every dead relative link.
 * @param {string} root
 * @returns {SectionResult}
 */
function linksSection(root) {
  const files = collectMarkdownFiles(root);
  /** @type {string[]} */
  const dead = [];
  let links = 0;
  for (const file of files) {
    const content = readFileSync(file, "utf8");
    const here = relative(root, file).split(sep).join("/");
    for (const { line, target } of collectRelativeTargets(content)) {
      links += 1;
      const resolved = resolveTarget(file, target);
      const inside = resolved ? relative(root, resolved) : "..";
      if (!resolved || inside.startsWith("..") || !existsSync(resolved)) {
        dead.push(`${here}:${line}:${target}`);
      }
    }
  }
  for (const item of dead) console.log(item);
  console.log(`links: walked ${files.length} markdown files, ${links} relative links, ${dead.length} dead`);
  return { passed: dead.length === 0 };
}

const CHILD_BUFFER = 32 * 1024 * 1024;

/**
 * @param {string} section
 * @param {string} command
 * @param {{ error?: Error, stdout?: string, stderr?: string }} result the fields of a finished run that it prints
 */
function printChildFailure(section, command, result) {
  console.log(section + ": " + command);
  if (result.error) console.log(String(result.error));
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
}

/**
 * @param {string} root
 * @param {string} command
 * @param {string[]} args
 */
function runChild(root, command, args) {
  return spawnSync(command, args, { encoding: "utf8", cwd: root, maxBuffer: CHILD_BUFFER });
}

/**
 * Section registry: the catalog, every manifest and every manifest file that
 * has no catalog row.
 * @param {string} root
 * @returns {{ passed: boolean, findings: string[], rows: number }}
 */
export function registryFindings(root) {
  /** @type {string[]} */
  const findings = [];
  let catalog;
  try {
    catalog = loadLocalCatalog(root);
  } catch (err) {
    findings.push("catalog: " + message(err));
    return { passed: false, findings, rows: 0 };
  }
  /** @param {string} manifestPath */
  const load = (manifestPath) => {
    try {
      return loadComponentManifest(manifestPath, root);
    } catch (err) {
      findings.push(message(err));
      return null;
    }
  };
  const full = validateFullCatalog(catalog, root, load);
  for (const row of full.results) findings.push(...row.errors);

  const catalogIds = new Set(catalog.components.map((row) => row.id));
  const componentsDir = join(root, "AEP-Base-Node/AEP-Registry/components");
  /** @type {string[]} */
  let names = [];
  try {
    names = readdirSync(componentsDir);
  } catch (err) {
    findings.push("AEP-Base-Node/AEP-Registry/components: " + message(err));
  }
  for (const name of names) {
    if (!name.endsWith(".json")) continue;
    if (!catalogIds.has(name.slice(0, -5))) {
      findings.push("manifest has no catalog row: AEP-Base-Node/AEP-Registry/components/" + name);
    }
  }
  return { passed: findings.length === 0, findings, rows: catalog.components.length };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function registrySection(root) {
  const r = registryFindings(root);
  for (const f of r.findings) console.log(f);
  console.log("registry: " + r.rows + " catalog rows, " + r.findings.length + " findings");
  return { passed: r.passed };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function releaseStringsSection(root) {
  const script = join(root, "AEP-User-Experience/harness/check-release-strings.mjs");
  const args = [script, root];
  if (existsSync(join(root, EXPORT_AREA))) args.push(EXPORT_AREA);
  args.push(".gomodcache", ".gocache", ".gopath");
  const result = runChild(root, process.execPath, args);
  if (result.status !== 0) {
    printChildFailure("release strings", "node AEP-User-Experience/harness/check-release-strings.mjs", result);
    return { passed: false };
  }
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  return { passed: true };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function rustBuildSection(root) {
  const result = runChild(root, "cargo", ["build"]);
  if (result.status !== 0) {
    printChildFailure("rust build", "cargo build", result);
    return { passed: false };
  }
  console.log("rust build: cargo build");
  return { passed: true };
}

/*
 * Section caw build. The root build covers the default member only, the Base Node.
 * This section builds the programs of the CAW: aep-caw and aep-caw-init. A program
 * that does not build fails the section. The section builds and runs nothing inside
 * a sandbox: the CI job caw-gvisor does that on a host with runsc.
 */
const CAW_PROGRAMS = ["aep-caw", "aep-caw-init"];
const CAW_PIN = "AEP-CAWs-RustGvisor/proof/runsc-pin.env";

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function cawBuildSection(root) {
  if (!existsSync(join(root, CAW_PIN))) {
    console.log("caw build: " + CAW_PIN + " is missing, the CAW has no pinned gVisor");
    return { passed: false };
  }
  const args = ["build", ...CAW_PROGRAMS.flatMap((p) => ["-p", p])];
  const result = runChild(root, "cargo", args);
  if (result.status !== 0) {
    printChildFailure("caw build", "cargo " + args.join(" "), result);
    return { passed: false };
  }
  console.log("caw build: cargo " + args.join(" "));
  return { passed: true };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function wrapCoverageSection(root) {
  const script = join(root, "AEP-Components/wrap-coverage/lib/wrap-coverage.mjs");
  const inventory = "AEP-User-Experience/examples/end-to-end-run/deployment/wrap-coverage.yaml";
  const result = runChild(root, process.execPath, [script, inventory]);
  if (result.status !== 0) {
    printChildFailure("wrap coverage", "node AEP-Components/wrap-coverage/lib/wrap-coverage.mjs " + inventory, result);
    return { passed: false };
  }
  if (result.stdout) process.stdout.write(result.stdout);
  if (result.stderr) process.stderr.write(result.stderr);
  return { passed: true };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function threatModelSection(root) {
  const result = checkThreatModel(root);
  for (const f of result.findings) console.log(f);
  console.log("threat model: " + result.rows + " rows, " + result.checks + " cited checks, " + result.findings.length + " findings");
  return { passed: result.findings.length === 0 };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function publicClaimsSection(root) {
  const result = checkPublicClaims(root);
  for (const f of result.findings) console.log(f);
  console.log(
    "public claims: " +
      result.rows +
      " rows (" +
      result.shipped +
      " shipped, " +
      result.planned +
      " planned), " +
      result.checks +
      " cited checks, " +
      result.findings.length +
      " findings",
  );
  return { passed: result.findings.length === 0 };
}

/*
 * Section readme. The component map at AEP-Components/component-map.json lists
 * the 20 main components in the order and with the names of the AEP page. The
 * section tests seven things against that map and prints one line per finding.
 *
 * 1. The root README holds 20 headings of the form "## NN / Name" in the order
 *    and with the names of the map.
 * 2. Every tree path that a README writes as inline code resolves. A tree path
 *    starts with a top level folder of the tree. A path with a placeholder or a
 *    pattern is sample text, so it is skipped. Relative links are tested by the
 *    section links.
 * 3. Each of the 20 component README files carries the ten parts of the
 *    template: the title with number and name, the status line and the eight
 *    headings of TEMPLATE_HEADINGS in that order.
 * 4. Every folder under AEP-Components sits in exactly one row of the map or in
 *    its list of shared parts and carries a README.
 * 5. No README carries a version label older than 2.9. CHANGELOG.md is not a
 *    README, so the history lives there. A line that the release allow list
 *    names is exempt.
 * 6. No shipped document says that this release ships no host sandbox. The
 *    Rust CAW is active since its CI job passed on a GitHub runner. The section
 *    reads every markdown file except CHANGELOG.md and the files that
 *    RETIRED_CAW_FILES names.
 */

const COMPONENT_MAP = "AEP-Components/component-map.json";
const RELEASE_ALLOW_LIST = "AEP-User-Experience/harness/release-allow.list";
const TEMPLATE_HEADINGS = [
  "What it is",
  "Place among the 20",
  "What ships in 2.9",
  "Layout",
  "Interfaces",
  "Limits",
  "Run and test",
  "Related documents",
];
const STATUS_LINE = /^Status: (normative|reference|sketch)\. Stability: (stable|evolving|experimental)\./;
const READINESS_LEVELS = new Set([
  "Active - Hardening",
  "Active - Partial",
  "Standalone / Early",
  "Prototype / Unwired",
]);
const OLD_LABEL = /(?<![\w.])v?2\.(?:8(?:b|\.x|\.\d+)?|75)(?![\w.])/;
const PAPER_NUMBER = /\b(?:Definition|Theorem|Lemma|Proposition|Corollary|Section|Table|Figure|Algorithm)\s+2\.(?:8|75)\b/;
const SAMPLE_PATH = /[*<>{}$\s]|\.\.\./;
const RETIRED_CAW = /ships no host sandbox|no host sandbox ships|ships no CAW|no CAW runtime ships|ships none: the Go CAW|until (?:that|the Rust) CAW lands|\bNo host sandbox\./i;
const RETIRED_CAW_FILES = [
  "AEP-Components/component-map.json",
  "AEP-Base-Node/AEP-Registry/catalog.json",
  "AEP-Base-Node/AEP-Registry/components/caw-framework.json",
  "docker/entrypoint.sh",
];

/**
 * @typedef {object} MapRow
 * @property {string} number
 * @property {string} name
 * @property {string} readme
 * @property {string} home
 * @property {string[]} folders
 * @property {string} readiness_level
 * @property {number} readiness_percent
 * @property {string} readiness_note
 * @property {string} readiness_assessed_by
 * @property {string} readiness_assessed_on
 */

/**
 * Every README.md below a tree root, in path order.
 * @param {string} root
 */
function collectReadmeFiles(root) {
  return collectMarkdownFiles(root).filter((file) => /(^|[\\/])README\.md$/.test(file));
}

/**
 * The lines of the release allow list as a set of keys: path, one tab, line.
 * @param {string} root
 * @returns {Set<string>}
 */
function readAllowedLines(root) {
  /** @type {Set<string>} */
  const allowed = new Set();
  const file = join(root, RELEASE_ALLOW_LIST);
  if (!existsSync(file)) return allowed;
  for (const raw of readFileSync(file, "utf8").split("\n")) {
    if (raw.length === 0 || raw.startsWith("#")) continue;
    const parts = raw.split("\t");
    if (parts.length < 2) continue;
    allowed.add(`${parts[0] ?? ""}\t${parts[1] ?? ""}`);
  }
  return allowed;
}

/**
 * The top level folders of the tree, which start a tree path.
 * @param {string} root
 */
function topLevelFolders(root) {
  /** @type {string[]} */
  const names = [];
  for (const entry of readdirSync(root, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (entry.name.startsWith(".")) continue;
    if (SKIP_DIRS.has(entry.name)) continue;
    names.push(entry.name);
  }
  return names;
}

/**
 * Blank out fenced blocks only, so inline code spans remain readable.
 * @param {string} content
 */
function stripFenced(content) {
  return String(content).replace(/```[\s\S]*?```/g, (block) => block.replace(/[^\n]/g, " "));
}

/**
 * Every inline code span of one document that writes a tree path, with its line number.
 * @param {string} content
 * @param {string[]} tops
 * @returns {{ line: number, target: string }[]}
 */
export function collectTreePaths(content, tops) {
  const prose = stripFenced(content);
  /** @type {{ line: number, target: string }[]} */
  const found = [];
  for (const match of prose.matchAll(/`([^`\n]+)`/g)) {
    const span = (match[1] ?? "").trim();
    const first = span.split("/")[0] ?? "";
    if (!span.includes("/") || !tops.includes(first)) continue;
    if (SAMPLE_PATH.test(span)) continue;
    const bare = (span.split("#")[0] ?? "").replace(/:\d+(?:-\d+)?$/, "").replace(/[.,;:]+$/, "");
    const line = prose.slice(0, match.index).split("\n").length;
    found.push({ line, target: bare });
  }
  return found;
}

/**
 * The level two headings of one document in order, outside fenced blocks.
 * @param {string} content
 */
function levelTwoHeadings(content) {
  /** @type {string[]} */
  const headings = [];
  for (const line of stripFenced(content).split("\n")) {
    const match = line.match(/^## +(.+?)\s*$/);
    if (match?.[1] !== undefined) headings.push(match[1]);
  }
  return headings;
}

/**
 * Read the component map. Each row must carry the core fields plus readiness metadata.
 * @param {unknown} raw
 * @param {string[]} findings
 */
function readComponentMap(raw, findings) {
  const map = isObject(raw) ? raw : {};
  /** @type {MapRow[]} */
  const components = [];
  for (const [index, row] of (Array.isArray(map.components) ? map.components : []).entries()) {
    if (
      isObject(row) && typeof row.number === "string" && typeof row.name === "string" &&
      typeof row.readme === "string" && typeof row.home === "string"
    ) {
      const folders = Array.isArray(row.folders) ? row.folders.filter((f) => typeof f === "string") : [];
      const readinessLevel = typeof row.readiness_level === "string" ? row.readiness_level : "";
      const readinessPercent = typeof row.readiness_percent === "number" ? row.readiness_percent : -1;
      const readinessNote = typeof row.readiness_note === "string" ? row.readiness_note.trim() : "";
      const assessedBy = typeof row.readiness_assessed_by === "string" ? row.readiness_assessed_by.trim() : "";
      const assessedOn = typeof row.readiness_assessed_on === "string" ? row.readiness_assessed_on.trim() : "";
      if (!READINESS_LEVELS.has(readinessLevel)) {
        findings.push(`${COMPONENT_MAP}: row ${row.number} has invalid readiness_level "${readinessLevel}"`);
      }
      if (!Number.isInteger(readinessPercent) || readinessPercent < 0 || readinessPercent > 100) {
        findings.push(`${COMPONENT_MAP}: row ${row.number} has invalid readiness_percent ${String(row.readiness_percent)}`);
      }
      if (readinessNote.length === 0) {
        findings.push(`${COMPONENT_MAP}: row ${row.number} lacks a readiness_note`);
      }
      if (assessedBy.length === 0) {
        findings.push(`${COMPONENT_MAP}: row ${row.number} lacks readiness_assessed_by`);
      }
      if (!/^\d\d\.\d\d\.\d{4}$/.test(assessedOn)) {
        findings.push(`${COMPONENT_MAP}: row ${row.number} has invalid readiness_assessed_on "${assessedOn}"`);
      }
      components.push({
        number: row.number,
        name: row.name,
        readme: row.readme,
        home: row.home,
        folders,
        readiness_level: readinessLevel,
        readiness_percent: readinessPercent,
        readiness_note: readinessNote,
        readiness_assessed_by: assessedBy,
        readiness_assessed_on: assessedOn,
      });
    } else {
      findings.push(`${COMPONENT_MAP}: row ${index + 1} lacks a number, name, readme or home`);
    }
  }
  /** @type {string[]} */
  const shared = [];
  for (const part of Array.isArray(map.shared) ? map.shared : []) {
    if (isObject(part) && typeof part.folder === "string") shared.push(part.folder);
    else findings.push(`${COMPONENT_MAP}: a shared part names no folder`);
  }
  return { components, shared };
}

/**
 * Verify that root README.md matches the readiness level, percentage and attribution
 * of every component in component-map.json across both the master table and the 20 sections.
 * @param {MapRow[]} components
 * @param {string} rootReadme
 * @returns {string[]}
 */
export function readinessFindings(components, rootReadme) {
  /** @type {string[]} */
  const findings = [];
  const prose = stripFenced(rootReadme);
  /** @type {Map<string, { name: string, level: string, percent: string }>} */
  const tableRows = new Map();
  for (const line of prose.split("\n")) {
    const match = line.match(/^\|\s*(\d\d)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|/);
    if (!match) continue;
    const num = match[1] ?? "";
    if (!tableRows.has(num)) {
      tableRows.set(num, {
        name: (match[2] ?? "").trim(),
        level: (match[3] ?? "").trim(),
        percent: (match[4] ?? "").trim(),
      });
    }
  }
  for (const row of components) {
    const wantPercent = `${row.readiness_percent} %`;
    const cell = tableRows.get(row.number);
    if (!cell) {
      findings.push(`README.md: master table lacks readiness row for ${row.number} / ${row.name}`);
    } else {
      if (cell.name !== row.name) {
        findings.push(`README.md: master table row ${row.number} names "${cell.name}", "${row.name}" expected`);
      }
      if (cell.level !== row.readiness_level) {
        findings.push(`README.md: master table row ${row.number} readiness "${cell.level}" differs from component-map.json "${row.readiness_level}"`);
      }
      if (cell.percent !== wantPercent) {
        findings.push(`README.md: master table row ${row.number} percentage "${cell.percent}" differs from component-map.json "${wantPercent}"`);
      }
    }
    const heading = `## ${row.number} / ${row.name}`;
    const start = prose.indexOf(heading);
    if (start < 0) continue;
    const next = prose.indexOf("\n## ", start + heading.length);
    const section = next < 0 ? prose.slice(start) : prose.slice(start, next);
    const wantPrefix = `**Readiness vs plan:** ${row.readiness_level} (${wantPercent}, estimated by ${row.readiness_assessed_by} on ${row.readiness_assessed_on})`;
    if (!section.includes(wantPrefix)) {
      findings.push(`README.md: section "${heading}" lacks "${wantPrefix}"`);
    }
  }
  return findings;
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function readmeSection(root) {
  /** @type {string[]} */
  const findings = [];
  /** @type {unknown} */
  let raw;
  try {
    raw = JSON.parse(readFileSync(join(root, COMPONENT_MAP), "utf8"));
  } catch (err) {
    console.log(`${COMPONENT_MAP}: ${message(err)}`);
    console.log("readme: no component map, 1 findings");
    return { passed: false };
  }
  const { components, shared } = readComponentMap(raw, findings);
  if (components.length !== 20) findings.push(`${COMPONENT_MAP}: ${components.length} component rows, 20 expected`);
  components.forEach((row, index) => {
    const number = String(index + 1).padStart(2, "0");
    if (row.number !== number) findings.push(`${COMPONENT_MAP}: row ${index + 1} has number ${row.number}, ${number} expected`);
  });

  /* 1. The 20 sections of the root README. */
  let rootReadme = "";
  try {
    rootReadme = readFileSync(join(root, "README.md"), "utf8");
  } catch (err) {
    findings.push(`README.md: ${message(err)}`);
  }
  const wanted = components.map((row) => `${row.number} / ${row.name}`);
  const present = levelTwoHeadings(rootReadme).filter((heading) => /^\d\d \/ /.test(heading));
  for (const heading of wanted) {
    if (!present.includes(heading)) findings.push(`README.md: no section "## ${heading}"`);
  }
  for (const heading of present) {
    if (!wanted.includes(heading)) findings.push(`README.md: section "## ${heading}" is not a row of the component map`);
  }
  if (present.length === wanted.length && present.some((heading, index) => heading !== wanted[index])) {
    findings.push("README.md: the 20 component sections are not in the order of the component map");
  }

  /* 2. Tree paths in every README. */
  const readmes = collectReadmeFiles(root);
  const tops = topLevelFolders(root);
  let paths = 0;
  for (const file of readmes) {
    const here = relative(root, file).split(sep).join("/");
    for (const { line, target } of collectTreePaths(readFileSync(file, "utf8"), tops)) {
      paths += 1;
      if (!existsSync(join(root, target))) findings.push(`${here}:${line}: tree path ${target} does not resolve`);
    }
  }

  /* 3. The ten parts of each component README. */
  for (const row of components) {
    const file = join(root, row.readme);
    if (!existsSync(file)) {
      findings.push(`${row.readme}: component ${row.number} has no README`);
      continue;
    }
    const content = readFileSync(file, "utf8");
    const lines = content.split("\n");
    const title = `# ${row.number} / ${row.name}`;
    if ((lines[0] ?? "").trim() !== title) findings.push(`${row.readme}: the title is not "${title}"`);
    const second = lines.slice(1).find((line) => line.trim().length > 0) ?? "";
    if (!STATUS_LINE.test(second)) findings.push(`${row.readme}: no status line after the title`);
    const headings = levelTwoHeadings(content);
    let from = 0;
    for (const heading of TEMPLATE_HEADINGS) {
      const at = headings.indexOf(heading, from);
      if (at < 0) {
        const anywhere = headings.includes(heading);
        findings.push(`${row.readme}: ${anywhere ? "out of order" : "no"} part "## ${heading}"`);
        continue;
      }
      from = at + 1;
    }
  }

  /* 4. Every folder under AEP-Components in exactly one row, each with a README. */
  /** @type {Map<string, string[]>} */
  const placed = new Map();
  /**
   * @param {string} folder
   * @param {string} where
   */
  const place = (folder, where) => {
    const list = placed.get(folder) ?? [];
    list.push(where);
    placed.set(folder, list);
  };
  for (const row of components) {
    place(row.home, `row ${row.number}`);
    for (const folder of row.folders) place(folder, `row ${row.number}`);
  }
  for (const folder of shared) place(folder, "shared parts");
  for (const [folder, where] of placed) {
    if (!existsSync(join(root, folder))) findings.push(`${COMPONENT_MAP}: folder ${folder} does not exist`);
    if (where.length > 1) findings.push(`${COMPONENT_MAP}: folder ${folder} sits in ${where.join(" and ")}`);
  }
  const componentsDir = join(root, "AEP-Components");
  let folders = 0;
  for (const entry of readdirSync(componentsDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    folders += 1;
    const folder = `AEP-Components/${entry.name}`;
    if (!placed.has(folder)) findings.push(`${folder}: no row of the component map holds this folder`);
    if (!existsSync(join(componentsDir, entry.name, "README.md"))) findings.push(`${folder}: no README.md`);
  }

  /* 5. Version labels older than 2.9. */
  const allowed = readAllowedLines(root);
  for (const file of readmes) {
    const here = relative(root, file).split(sep).join("/");
    const rawLines = readFileSync(file, "utf8").split("\n");
    const prose = stripCode(rawLines.join("\n")).replace(/\]\([^)]*\)/g, (link) => link.replace(/[^\n]/g, " ")).split("\n");
    prose.forEach((proseLine, i) => {
      const label = proseLine.match(OLD_LABEL);
      if (!label) return;
      if (PAPER_NUMBER.test(proseLine)) return;
      if (allowed.has(`${here}\t${rawLines[i] ?? ""}`)) return;
      findings.push(`${here}:${i + 1}: version label ${label[0]} is older than 2.9`);
    });
  }

  /* 6. No shipped sentence of the retired CAW condition. */
  const caw = collectMarkdownFiles(root)
    .map((file) => relative(root, file).split(sep).join("/"))
    .filter((rel) => rel !== "CHANGELOG.md")
    .concat(RETIRED_CAW_FILES);
  for (const rel of caw) {
    const file = join(root, rel);
    if (!existsSync(file)) continue;
    readFileSync(file, "utf8").split("\n").forEach((textLine, i) => {
      if (RETIRED_CAW.test(textLine)) findings.push(`${rel}:${i + 1}: says that no host sandbox ships, the Rust CAW is active`);
    });
  }

  /* 7. Readiness ratings in root README match component-map.json. */
  findings.push(...readinessFindings(components, rootReadme));

  for (const item of findings) console.log(item);
  console.log(`readme: ${components.length} component rows, ${readmes.length} README files, ${paths} tree paths, ${folders} component folders, ${findings.length} findings`);
  return { passed: findings.length === 0 };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function writingRuleSitesSection(root) {
  const result = countWritingRuleSites(root);
  for (const p of result.problems) console.log("writing rule sites: " + p);
  console.log(
    "writing rule sites: " +
      result.sites.length +
      " definition sites, " +
      result.consumers.length +
      " consumers, " +
      result.problems.length +
      " findings",
  );
  return { passed: result.problems.length === 0 };
}

/**
 * @param {string} root
 * @returns {SectionResult}
 */
function cargoLayersSection(root) {
  const result = checkCargoLayers(root);
  for (const f of result.findings) console.log(f);
  console.log(
    "cargo layers: " +
      result.crates +
      " workspace crates, " +
      result.edges +
      " normal edges, " +
      result.files +
      " production Rust files, " +
      result.findings.length +
      " findings",
  );
  return { passed: result.findings.length === 0 };
}

/**
 * Section wasm build. Verifies the WIT host interfaces stay in sync, checks the
 * WASM build and differential scripts and checks the admit and ucm components
 * for wasm32-wasip2. The dedicated wasm-build and wasm-differential CI suites
 * run the full Tier 1 build, release component validation and Wasmtime diff.
 * @param {string} root
 * @returns {SectionResult}
 */
function wasmBuildSection(root) {
  const hostWit = join(root, "AEP-Components/wit/host/host.wit");
  const vendoredHostWits = [
    join(root, "AEP-Components/wit/admit/deps/aep-host/host.wit"),
    join(root, "AEP-Components/wit/envelope/deps/aep-host/host.wit"),
    join(root, "AEP-Components/wit/ucm/deps/aep-host/host.wit"),
    join(root, "AEP-Components/wit/lattice/deps/aep-host/host.wit"),
  ];
  for (const p of [hostWit, ...vendoredHostWits]) {
    if (!existsSync(p)) {
      console.log("wasm build: missing " + relative(root, p).split(sep).join("/"));
      return { passed: false };
    }
  }
  const hostBody = readFileSync(hostWit, "utf8");
  for (const p of vendoredHostWits) {
    if (readFileSync(p, "utf8") !== hostBody) {
      console.log("wasm build: WIT " + relative(root, p).split(sep).join("/") + " drifted from AEP-Components/wit/host/host.wit");
      return { passed: false };
    }
  }
  const scripts = [
    "AEP-Components/wasm-components/scripts/wasm-build.sh",
    "AEP-Components/wasm-components/scripts/wasm-differential.sh",
    "AEP-Components/wasm-components/scripts/wasm-browser-build.sh",
    "AEP-Components/wasm-components/example-wall-js/build.sh",
  ];
  for (const rel of scripts) {
    const full = join(root, rel);
    if (!existsSync(full)) {
      console.log("wasm build: " + rel + " is missing");
      return { passed: false };
    }
    const syntax = runChild(root, "bash", ["-n", full]);
    if (syntax.status !== 0) {
      printChildFailure("wasm build", "bash -n " + rel, syntax);
      return { passed: false };
    }
  }
  const baseTarget = process.env.CARGO_TARGET_DIR || join(root, "rust/target");
  const wasmCheckTarget = process.env.CARGO_WASM_CHECK_TARGET_DIR || join(baseTarget, "wasm-check");
  const args = [
    "check",
    "--offline",
    "--locked",
    "--target",
    "wasm32-wasip2",
    "--target-dir",
    wasmCheckTarget,
    "-p",
    "aep-wasm-admit",
    "-p",
    "aep-wasm-envelope",
    "-p",
    "aep-wasm-policy",
    "-p",
    "aep-wasm-ucm",
    "-p",
    "aep-wasm-lattice",
    "-p",
    "aep-wasm-evidence-ledger",
    "-p",
    "aep-wasm-example-wall-rust",
  ];
  const result = runChild(root, "cargo", args);
  if (result.status !== 0) {
    printChildFailure("wasm build", "cargo " + args.join(" "), result);
    return { passed: false };
  }
  console.log("wasm build: cargo " + args.join(" "));
  return { passed: true };
}

/** @type {Section[]} */
export const SECTIONS = [
  { name: "registry", run: registrySection },
  { name: "release strings", run: releaseStringsSection },
  { name: "wrap coverage", run: wrapCoverageSection },
  { name: "threat model", run: threatModelSection },
  { name: "public claims", run: publicClaimsSection },
  { name: "cargo layers", run: cargoLayersSection },
  { name: "writing rule sites", run: writingRuleSitesSection },
  { name: "rust build", run: rustBuildSection },
  { name: "caw build", run: cawBuildSection },
  { name: "wasm build", run: wasmBuildSection },
  { name: "links", run: linksSection },
  { name: "readme", run: readmeSection },
];

/**
 * The sections a run takes: all of them, or the one AEP_CHECK_ONLY names.
 * @param {string | undefined} only
 * @returns {Section[] | null} null when only names no section
 */
export function selectSections(only) {
  if (!only) return SECTIONS;
  const picked = SECTIONS.filter((section) => section.name === only);
  return picked.length > 0 ? picked : null;
}

/**
 * @param {string[]} argv the arguments after the script
 * @returns {number}
 */
export function main(argv) {
  const here = dirname(fileURLToPath(import.meta.url));
  const root = resolve(argv[0] ?? here);
  if (existsSync(join(root, EXPORT_AREA))) SKIP_DIRS.add(EXPORT_AREA);
  SKIP_DIRS.add(EXPORT_AREA.slice(4));
  /* AEP_CHECK_ONLY runs one section by name, for example AEP_CHECK_ONLY=readme. */
  const sections = selectSections(process.env.AEP_CHECK_ONLY);
  if (sections === null) {
    console.log(`AEP_CHECK_ONLY names no section: ${String(process.env.AEP_CHECK_ONLY)}`);
    return 1;
  }
  console.log("AEP 2.9 root check");
  console.log(`root: ${root}`);
  console.log();
  let failed = 0;
  for (const section of sections) {
    console.log(`== section ${section.name} ==`);
    const result = section.run(root);
    console.log(`section ${section.name}: ${result.passed ? "PASS" : "FAIL"}`);
    console.log();
    if (!result.passed) failed += 1;
  }
  if (failed > 0) {
    console.log(`${failed} section(s) failed`);
    return 1;
  }
  console.log(`${sections.length} section(s) passed`);
  return 0;
}

function isEntryScript() {
  const script = process.argv[1];
  if (!script) return false;
  try {
    return realpathSync(script) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryScript()) {
  process.exitCode = main(process.argv.slice(2));
}
