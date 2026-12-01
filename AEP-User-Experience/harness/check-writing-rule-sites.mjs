#!/usr/bin/env node
// @ts-check
/*
 * check-writing-rule-sites.mjs
 *
 * Counts the definition sites of the writing rule family. Policy DUP-286-P1.
 *
 * A definition site is a code file that decides a writing rule on its own, which
 * means it carries a matcher for a family rule and it does not read the one
 * compiled wall set. A file that reads the compiled set is a consumer, and a file
 * that only declares the rule ids is a label list.
 *
 * The count must be one. The one site is the admit crate, which holds the rule
 * table and the one matcher dispatch, and the rule source is compiled there.
 *
 * Run:  node AEP-User-Experience/harness/check-writing-rule-sites.mjs [tree root]
 * Exit: 0 when the family has one definition site, 1 otherwise.
 */

import { readFileSync, readdirSync, realpathSync, statSync } from 'node:fs';
import { join, relative, extname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { writingRuleTable } from '../../AEP-Components/admit/lib/writing-rules.mjs';

const ONE_SITE = 'AEP-Components/admit/crate/src/lib.rs';
const SELF_SCRIPT = 'AEP-User-Experience/harness/check-writing-rule-sites.mjs';
const SOURCE = 'AEP-Policy-System/reference/writing.gap';

const FAMILY = [
  'no_em_dashes', 'no_en_dashes', 'no_dash_substitutes', 'no_box_drawing_dashes',
  'no_minus_as_dash', 'no_double_hyphen', 'no_oxford_comma', 'punctuation_word_space',
  'space_before_spaced_signs', 'attach_comma_semicolon', 'attach_double_colon',
];

const READS_THE_SET = [
  'line_closes_rule', 'compile_writing_walls', 'compileWritingWalls',
  'writingRuleNamed', 'writingRuleTable', 'kernelClosedRules', 'runEpscomValidateWriting',
];
const READS_RE = new RegExp(`\\b(?:${READS_THE_SET.join('|')})\\b`);
const CODE_EXT = new Set(['.rs', '.mjs', '.js', '.ts', '.tsx', '.mts', '.cjs']);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'target', 'dist', 'build']);
const DOC_EXT = new Set(['.md', '.gap', '.json', '.yaml', '.yml', '.txt', '.html']);

/** Build forbidden prose dash and Oxford comma matchers from the one writing rule table. */
export function dashMatcherPatterns() {
  /** @type {string[]} */
  const out = [];
  for (const rule of writingRuleTable()) {
    for (const cp of rule.code_points ?? []) {
      const hex = cp.toString(16).toLowerCase().padStart(4, '0');
      out.push(`\\u{${hex}}`, `\\u${hex}`);
    }
    if (rule.id === 'no_oxford_comma') {
      for (const pat of rule.patterns ?? []) {
        if (pat) out.push(pat);
      }
    }
  }
  return out;
}

const MATCHER_PATTERNS = dashMatcherPatterns();

/**
 * @param {string} root
 * @param {string} dir
 * @param {string[]} out
 */
function walk(root, dir, out) {
  for (const name of readdirSync(dir)) {
    if (SKIP_DIRS.has(name)) continue;
    const full = join(dir, name);
    let st;
    try { st = statSync(full); } catch { continue; }
    if (st.isDirectory()) walk(root, full, out);
    else if (st.isFile()) {
      const ext = extname(name).toLowerCase();
      if (DOC_EXT.has(ext)) continue;
      if (!CODE_EXT.has(ext)) continue;
      if (st.size > 2000000) continue;
      out.push(relative(root, full));
    }
  }
}

const TEST_OPS = ['.includes(', '.contains(', '.indexOf(', '.test(', '.match(', 'contains_char(', 'has('];

/**
 * A matcher is a test of a writing pattern, not a string that carries a sample.
 * @param {string} text
 */
export function carriesMatcher(text) {
  if (!MATCHER_PATTERNS.some((p) => text.includes(p))) return false;
  for (const line of text.split('\n')) {
    if (/^\s*(\*|#|\/\/)/.test(line)) continue;
    const carriesPattern = MATCHER_PATTERNS.some((p) => line.includes(p));
    if (!carriesPattern) continue;
    const codeOnly = stripCommentsAndStrings(line);
    if (!TEST_OPS.some((op) => codeOnly.includes(op))) continue;
    return true;
  }
  return false;
}

/**
 * Strip comments and quoted string literals from a code line so identifier checks
 * count real calls/imports of a writing rule site rather than string samples.
 * @param {string} line
 */
function stripCommentsAndStrings(line) {
  let out = '';
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    const next = line[i + 1];
    if (!inSingle && !inDouble && !inBacktick && ch === '/' && next === '/') break;
    if (!inSingle && !inDouble && !inBacktick && ch === '\\') {
      out += ' ';
      continue;
    }
    if (inSingle || inDouble || inBacktick) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if ((inSingle && ch === '\'') || (inDouble && ch === '"') || (inBacktick && ch === '`')) {
        inSingle = false;
        inDouble = false;
        inBacktick = false;
      }
      out += ' ';
      continue;
    }
    if (ch === '\'') { inSingle = true; out += ' '; continue; }
    if (ch === '"') { inDouble = true; out += ' '; continue; }
    if (ch === '`') { inBacktick = true; out += ' '; continue; }
    out += ch;
  }
  return out;
}

/** @param {string} text */
export function readsTheSet(text) {
  if (!READS_RE.test(text)) return false;
  for (const line of text.split('\n')) {
    if (/^\s*(\*|#|\/\/)/.test(line)) continue;
    if (!READS_RE.test(line)) continue;
    if (READS_RE.test(stripCommentsAndStrings(line))) return true;
  }
  return false;
}

/**
 * Count the definition sites, consumers and label lists of the family under a
 * tree root.
 * @param {string} root
 */
export function countWritingRuleSites(root) {
  /** @type {string[]} */
  const files = [];
  walk(root, root, files);
  files.sort();

  /** @type {string[]} */
  const sites = [];
  /** @type {string[]} */
  const consumers = [];
  /** @type {string[]} */
  const labels = [];

  for (const rel of files) {
    if (rel === SELF_SCRIPT) continue;
    let text = '';
    try { text = readFileSync(join(root, rel), 'utf8'); } catch { continue; }
    if (rel === ONE_SITE) { sites.push(rel); continue; }
    const decidedHere = carriesMatcher(text);
    const reads = readsTheSet(text);
    if (decidedHere && !reads) sites.push(rel);
    else if (reads) consumers.push(rel);
    else if (FAMILY.filter((id) => text.includes(id)).length >= 3) labels.push(rel);
  }

  const sourceText = readFileSync(join(root, SOURCE), 'utf8');
  const sourceIds = FAMILY.filter((id) => sourceText.includes('"' + id + '"'));
  /** @type {string[]} */
  const problems = [];
  if (sites.length !== 1) problems.push('the family has ' + String(sites.length) + ' definition sites');
  if (sourceIds.length !== FAMILY.length) {
    problems.push('the rule source names ' + String(sourceIds.length) + ' of ' + String(FAMILY.length));
  }
  return { family: FAMILY.length, sourceIds, sites, consumers, labels, problems };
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
  const r = countWritingRuleSites(resolve(process.argv[2] ? process.argv[2] : process.cwd()));
  const out = (/** @type {string} */ line) => process.stdout.write(line + '\n');
  out('check-writing-rule-sites: family rules ' + String(r.family));
  out('check-writing-rule-sites: the rule source names ' + String(r.sourceIds.length) + ' rules');
  out('check-writing-rule-sites: definition sites ' + String(r.sites.length));
  for (const s of r.sites) out('  decides ' + s);
  out('check-writing-rule-sites: consumers ' + String(r.consumers.length));
  for (const c of r.consumers) out('  reads ' + c);
  out('check-writing-rule-sites: id label lists ' + String(r.labels.length));
  for (const l of r.labels) out('  labels ' + l);
  for (const p of r.problems) out('check-writing-rule-sites: FAIL, ' + p);
  if (r.problems.length === 0) {
    out('check-writing-rule-sites: PASS, one definition site and ' + String(r.consumers.length) + ' consumers');
  }
  process.exitCode = r.problems.length === 0 ? 0 : 1;
}
