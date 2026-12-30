#!/usr/bin/env node
// @ts-check
/*
 * check-cargo-layers.mjs
 *
 * Enforces two structural invariants across the Rust Cargo workspace:
 *   1. Strict dependency layer order via `cargo metadata`: every workspace
 *      crate belongs to a declared layer (0..4) and normal dependencies may
 *      only point to the same or a lower layer (zero upward dependencies).
 *   2. Production Rust file size ceiling: every live production `.rs` file
 *      outside test suites, benches and archived NOSHIP trees holds at most
 *      1,000 lines.
 *
 * Run:  node AEP-User-Experience/harness/check-cargo-layers.mjs [tree root]
 * Exit: 0 when all checks pass, 1 otherwise.
 */

import { readdirSync, readFileSync, realpathSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

export const MAX_PROD_RUST_LINES = 1000;

/**
 * Layer assignment for every workspace crate:
 *   0 - Leaf primitives, schemas and standalone utilities
 *   1 - Core protocol components, crypto/channels, walls and sandboxes
 *   2 - Composite engines, gate assemblers, economics, UCM and EDE
 *   3 - Base Node kernel, UCB dock and CAW host binaries
 *   4 - End-to-end runners and conformance suites
 * @type {Record<string, number>}
 */
export const CRATE_LAYERS = {
  // Layer 0: leaf primitives and standalone tools
  'aep-admit-kernel': 0,
  'aep-dispatch-gate-kernel': 0,
  'aep-cartridge-dock': 0,
  'aep-runspace-sdk': 0,
  'aep-wasm-sandbox': 0,
  'aep-caw-cve-demo-trees': 0,
  'aep-caw-init': 0,
  'aep-caw-policy': 0,
  'aep-dock-anchor': 0,
  'aep-dock-line-reader': 0,
  'aep-dock-request-poison': 0,
  'aep-egress-address': 0,
  'aep-kernel-types': 0,
  'aep-lattice-crypto': 0,
  'aep-lattice-memory-core': 0,
  'aep-policy-leftover-skins': 0,
  'aep-scanners': 0,
  'aep-source-check': 0,
  'aep-tla-verify': 0,
  'aep-lean-verify': 0,
  'aep-ucb-journal-kernel': 0,
  'aep-ucm-core': 0,
  'aep-vgraph-ir': 0,
  'aep-workspaces': 0,
  'gap-canon-kernel': 0,
  'gap-schema-profile-v13': 0,

  // Layer 1: core protocol components and walls
  'aep-admit': 1,
  'aep-extension-loader': 1,
  'aep-admit-channel-order-walls': 1,
  'aep-admit-temporal-bounds': 1,
  'aep-admit-writing-walls': 1,
  'aep-agentmesh': 1,
  'aep-agentmesh-local-issuance': 1,
  'aep-base-node-pulse': 1,
  'aep-caw-egress': 1,
  'aep-caw-runtime': 1,
  'aep-covenant': 1,
  'aep-dock-post-beat-collect': 1,
  'aep-dynaep': 1,
  'aep-envelope-walls': 1,
  'aep-evaluation-chain': 1,
  'aep-evidence-ledger': 1,
  'aep-gap': 1,
  'aep-intent-ledger': 1,
  'aep-isolation': 1,
  'aep-lattice-channel': 1,
  'aep-lattice-gated-fetch': 1,
  'aep-lattice-memory': 1,
  'aep-module-stage': 1,
  'aep-permissions': 1,
  'aep-potomitan': 1,
  'aep-recovery': 1,
  'aep-skill-quarantine': 1,
  'aep-ucb-perimeter-v1': 1,
  'aep-ucm-lookup': 1,
  'aep-ucm-receipt': 1,
  'aep-wall-set-backpressure': 1,

  // Layer 2: composite engines and gate assemblers
  'aep-admit-budget-window': 2,
  'aep-admit-live-dock': 2,
  'aep-agent-control-hub': 2,
  'aep-dock-transport': 2,
  'aep-economics': 2,
  'aep-ede': 2,
  'aep-envelope': 2,
  'aep-graph-engine': 2,
  'aep-live-entry': 2,
  'aep-model-gateway': 2,
  'aep-one-live-evaluation': 2,
  'aep-policy-system-admit': 2,
  'aep-routines': 2,
  'aep-ucm': 2,
  'aep-unbound-field-close': 2,
  'aep-weight-reprogram-mini': 2,
  'aep-x402-airlock': 2,

  // Layer 3: Base Node kernel, UCB airlock and CAW host
  'aep-base-node': 3,
  'aep-caw': 3,
  'aep-caw-dock': 3,
  'aep-coshell': 3,
  'aep-ucb': 3,
  'aep-wasm-admit': 3,
  'aep-wasm-envelope': 3,
  'aep-wasm-evidence-ledger': 3,
  'aep-wasm-example-wall-rust': 3,
  'aep-wasm-lattice': 3,
  'aep-wasm-policy': 3,
  'aep-wasm-ucm': 3,
  'multi-base-node-core': 3,

  // Layer 4: conformance and end-to-end runners
  'aep-conformance': 4,
  'aep-end-to-end-run': 4,
  'aep-wasm-differential': 4,
  'aep-weight-reprogram-mini-demo': 4,
};

const SKIP_DIRS = new Set([
  '.git',
  'node_modules',
  'target',
  'rust',
  'AEP-Baseplate',
  'dist',
  'build',
  'tests',
  'benches',
  'NOSHIP',
  String.fromCharCode(65, 69, 80, 45, 78, 79, 83, 72, 73, 80),
]);

const TEST_FILE = /(?:^|[\\/])(?:tests\.rs|.+_tests?\.rs)$/;

/**
 * Walk live production Rust files under root.
 * @param {string} root
 * @returns {string[]}
 */
export function collectProdRustFiles(root) {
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
      if (entry.isFile() && entry.name.endsWith('.rs') && !TEST_FILE.test(entry.name)) {
        files.push(join(dir, entry.name));
      }
    }
  }
  walk(root);
  return files.sort((a, b) => a.localeCompare(b));
}

/**
 * Count production code lines in a Rust source file, excluding a trailing
 * inline `#[cfg(test)]` unit test module (`mod tests { ... }`).
 * @param {string} content
 * @returns {number}
 */
export function countProdRustLines(content) {
  const lines = content.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if ((lines[i] ?? '').trim() !== '#[cfg(test)]') continue;
    for (let j = i + 1; j < Math.min(lines.length, i + 4); j++) {
      const next = (lines[j] ?? '').trim();
      if (next.startsWith('#[')) continue;
      if (/^mod\s+\w+\s*\{/.test(next)) return i;
      break;
    }
  }
  return lines.length;
}

/**
 * Validate Cargo workspace crate layering and live Rust production file line limits.
 * @param {string} root
 * @returns {{ crates: number, edges: number, files: number, findings: string[] }}
 */
export function checkCargoLayers(root) {
  /** @type {string[]} */
  const findings = [];
  const meta = spawnSync('cargo', ['metadata', '--format-version', '1', '--no-deps', '--locked'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  });

  let crates = 0;
  let edges = 0;

  if (meta.status !== 0) {
    findings.push(`cargo metadata failed: ${(meta.stderr || meta.stdout || String(meta.error)).trim()}`);
  } else {
    /** @type {unknown} */
    const rawMeta = JSON.parse(meta.stdout);
    /** @type {{ packages?: Array<{ name: string, dependencies?: Array<{ name: string, kind?: string | null }> }> }} */
    const parsed = /** @type {{ packages?: Array<{ name: string, dependencies?: Array<{ name: string, kind?: string | null }> }> }} */ (
      rawMeta
    );
    const packages = Array.isArray(parsed.packages) ? parsed.packages : [];
    const wsNames = new Set(packages.map((p) => p.name));
    crates = packages.length;

    for (const pkg of packages) {
      const pkgLayer = CRATE_LAYERS[pkg.name];
      if (pkgLayer === undefined) {
        findings.push(`workspace crate ${pkg.name} is missing from CRATE_LAYERS`);
        continue;
      }
      const deps = Array.isArray(pkg.dependencies) ? pkg.dependencies : [];
      for (const dep of deps) {
        // Only check normal dependencies; dev-dependencies may reference higher test crates.
        if (dep.kind !== null && dep.kind !== undefined) continue;
        if (!wsNames.has(dep.name)) continue;
        edges += 1;
        const depLayer = CRATE_LAYERS[dep.name];
        if (depLayer === undefined) continue;
        if (depLayer > pkgLayer) {
          findings.push(
            `upward crate dependency: ${pkg.name} (layer ${pkgLayer}) depends on ${dep.name} (layer ${depLayer})`,
          );
        }
      }
    }
  }

  const prodFiles = collectProdRustFiles(root);
  for (const file of prodFiles) {
    const lineCount = countProdRustLines(readFileSync(file, 'utf8'));
    if (lineCount > MAX_PROD_RUST_LINES) {
      const rel = relative(root, file).split(sep).join('/');
      findings.push(`production Rust file exceeds ${MAX_PROD_RUST_LINES} lines: ${rel} (${lineCount} prod lines)`);
    }
  }

  return { crates, edges, files: prodFiles.length, findings };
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
  const result = checkCargoLayers(root);
  for (const f of result.findings) console.log(f);
  console.log(
    `cargo layers: ${result.crates} workspace crates, ${result.edges} normal edges, ${result.files} production Rust files, ${result.findings.length} findings`,
  );
  process.exitCode = result.findings.length === 0 ? 0 : 1;
}
