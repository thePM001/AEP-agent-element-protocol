#!/usr/bin/env node
// @ts-check
/*
 * check-public-claims.mjs
 *
 * Verifies that PUBLIC_CLAIMS.md maps every public capability statement to
 * either a real conformance id (CC-NN), a real running test (path::name) or an
 * explicit Planned boundary, and that README.md links PUBLIC_CLAIMS.md.
 *
 * Run:  node AEP-User-Experience/harness/check-public-claims.mjs [tree root]
 * Exit: 0 when every row verifies, 1 otherwise.
 */

import { existsSync, readFileSync, realpathSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { listedChecks, testExists } from './check-threat-model-trace.mjs';

export const CLAIMS_FILE = 'PUBLIC_CLAIMS.md';
export const CLAIMS_LINKED_FROM = ['README.md'];

const ROW = /^\|\s*(CL-\d+)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*([^|]+?)\s*\|\s*$/;
const TICKED = /`([^`]+)`/g;
const ALLOWED_STATUS = new Set(['Shipped', 'Planned']);

/**
 * Check PUBLIC_CLAIMS.md under a tree root.
 * @param {string} root
 * @returns {{ rows: number, shipped: number, planned: number, checks: number, findings: string[] }}
 */
export function checkPublicClaims(root) {
  /** @type {string[]} */
  const findings = [];
  const filePath = join(root, CLAIMS_FILE);
  if (!existsSync(filePath)) {
    return { rows: 0, shipped: 0, planned: 0, checks: 0, findings: [`${CLAIMS_FILE} is missing`] };
  }
  const text = readFileSync(filePath, 'utf8');
  const listed = listedChecks(root);

  let rows = 0;
  let shipped = 0;
  let planned = 0;
  let checks = 0;
  /** @type {Set<string>} */
  const seen = new Set();

  for (const line of text.split('\n')) {
    const match = line.match(ROW);
    if (!match) continue;
    const id = (match[1] ?? '').trim();
    const claim = (match[3] ?? '').trim();
    const status = (match[4] ?? '').trim();
    const verification = (match[5] ?? '').trim();

    if (seen.has(id)) findings.push(`${CLAIMS_FILE} row ${id} appears twice`);
    seen.add(id);
    rows += 1;

    if (claim.length === 0) findings.push(`${CLAIMS_FILE} row ${id} has an empty claim`);
    if (!ALLOWED_STATUS.has(status)) {
      findings.push(`${CLAIMS_FILE} row ${id} has invalid status "${status}" (expected Shipped or Planned)`);
      continue;
    }

    if (status === 'Planned') {
      planned += 1;
      if (verification.length === 0 || !/\bplanned\b/i.test(verification)) {
        findings.push(`${CLAIMS_FILE} row ${id} is Planned but lacks an explicit planned scope note`);
      }
      continue;
    }

    shipped += 1;
    const refs = [...verification.matchAll(TICKED)].map((m) => (m[1] ?? '').trim());
    if (refs.length === 0) {
      findings.push(`${CLAIMS_FILE} row ${id} is Shipped but cites no conformance check or test`);
      continue;
    }
    for (const ref of refs) {
      checks += 1;
      if (/^CC-\d{2}$/.test(ref)) {
        if (!listed.has(ref)) {
          findings.push(`${CLAIMS_FILE} row ${id} cites ${ref}, which the conformance manifest does not list`);
        }
        continue;
      }
      const found = testExists(root, ref);
      if (!found.ok) {
        findings.push(`${CLAIMS_FILE} row ${id} cites ${ref}, which ${found.why}`);
      }
    }
  }

  if (rows === 0) findings.push(`${CLAIMS_FILE} holds no claim rows`);

  for (const rel of CLAIMS_LINKED_FROM) {
    const p = join(root, rel);
    if (!existsSync(p) || !readFileSync(p, 'utf8').includes(CLAIMS_FILE)) {
      findings.push(`${rel} does not link ${CLAIMS_FILE}`);
    }
  }

  return { rows, shipped, planned, checks, findings };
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
  const root = resolve(process.argv[2] ? process.argv[2] : process.cwd());
  const result = checkPublicClaims(root);
  for (const f of result.findings) console.log(f);
  console.log(
    `public claims: ${result.rows} rows (${result.shipped} shipped, ${result.planned} planned), ${result.checks} cited checks, ${result.findings.length} findings`,
  );
  process.exitCode = result.findings.length === 0 ? 0 : 1;
}
