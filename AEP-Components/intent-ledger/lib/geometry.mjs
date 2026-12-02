#!/usr/bin/env node
/**
 * Public Dual-Galois Discrete Geometry Engine (TypeScript/ESM parity with Rust `aep-intent-ledger`).
 *
 * 100 % public, non-hyperbolic discrete math:
 * - Complete-Lattice Mathematical Morphology (Matheron, Serra, Bloch & Lang)
 * - Bounded-Window Formal Concept Analysis (Ganter & Wille)
 * - Ultrametric Path Prefix Tree & Canonical Containment (DENY on miss)
 * - Tropical (min, +) Component Dependency Metric & Alexandrov Betti-0 Connectedness
 */

import { existsSync, lstatSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";

export const GEOMETRY_ID = "dual-galois-morpho-fca-ultrametric-v1";
export const DEFAULT_FCA_WINDOW = 256;
export const DEFAULT_FCA_MAX_CONCEPTS = 256;

/**
 * Recursively sort JSON object keys for byte-identical Rust/TS hashing.
 * @param {unknown} value
 * @returns {unknown}
 */
export function canonicalizeJson(value) {
  if (Array.isArray(value)) {
    return value.map(canonicalizeJson);
  }
  if (value !== null && typeof value === "object") {
    /** @type {Record<string, unknown>} */
    const out = {};
    const obj = /** @type {Record<string, unknown>} */ (value);
    for (const k of Object.keys(obj).sort()) {
      if (obj[k] !== undefined) {
        out[k] = canonicalizeJson(obj[k]);
      }
    }
    return out;
  }
  return value;
}

/**
 * @param {string} targetPath
 * @returns {string | null}
 */
function deepestExistingAncestor(targetPath) {
  let cur = targetPath;
  for (;;) {
    if (existsSync(cur)) return cur;
    try {
      lstatSync(cur);
      return cur;
    } catch {
      /* not present */
    }
    const parent = dirname(cur);
    if (parent === cur) return null;
    cur = parent;
  }
}

/**
 * Canonicalize a repository path with DENY-on-miss containment checks.
 * Rejects empty paths, NUL bytes, drive letters, `..` traversal, external absolute paths
 * and symlinks resolving outside `repoRoot`.
 * @param {string} raw
 * @param {string | null} [repoRoot]
 * @returns {string}
 */
export function normalizeRepoPath(raw, repoRoot = null) {
  if (typeof raw !== "string") {
    throw new Error("path containment DENY on miss: non-string path");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("path containment DENY on miss: empty path");
  }
  if (trimmed.includes("\0")) {
    throw new Error(`path containment DENY on miss for '${raw}': NUL byte prohibited`);
  }
  const unified = trimmed.replaceAll("\\", "/");
  if (/^[A-Za-z]:/.test(unified)) {
    throw new Error(`path containment DENY on miss for '${raw}': drive-letter path prohibited`);
  }

  let relStr = unified;
  if (unified.startsWith("/")) {
    if (!repoRoot) {
      throw new Error(
        `path containment DENY on miss for '${raw}': absolute path denied without repoRoot`,
      );
    }
    if (unified.split("/").includes("..")) {
      throw new Error(`path containment DENY on miss for '${raw}': parent traversal prohibited`);
    }
    const canonRoot = existsSync(repoRoot) ? realpathSync(repoRoot) : resolve(repoRoot);
    const resolvedCand = existsSync(unified) ? realpathSync(unified) : resolve(unified);
    const rel = relative(canonRoot, resolvedCand).replaceAll("\\", "/");
    if (!rel || rel === "." || rel.startsWith("..") || isAbsolute(rel)) {
      throw new Error(`path containment DENY on miss for '${raw}': absolute path escapes repoRoot`);
    }
    relStr = rel;
  }

  /** @type {string[]} */
  const segments = [];
  for (const seg of relStr.split("/")) {
    if (!seg || seg === ".") continue;
    if (seg === "..") {
      throw new Error(`path containment DENY on miss for '${raw}': parent traversal '..' prohibited`);
    }
    segments.push(seg);
  }
  if (segments.length === 0) {
    throw new Error(`path containment DENY on miss for '${raw}': path resolves to repo root`);
  }
  const normalized = segments.join("/");

  if (repoRoot && existsSync(repoRoot)) {
    const canonRoot = realpathSync(repoRoot);
    const joined = join(canonRoot, normalized);
    const anc = deepestExistingAncestor(joined);
    if (anc) {
      const canonAnc = realpathSync(anc);
      const check = relative(canonRoot, canonAnc);
      if (check.startsWith("..") || isAbsolute(check)) {
        throw new Error(`path containment DENY on miss for '${raw}': symlink escapes repoRoot`);
      }
    }
  }

  return normalized;
}

/**
 * Longest common leading directory segment count.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function lcaDepth(a, b) {
  const ap = a.split("/").filter(Boolean);
  const bp = b.split("/").filter(Boolean);
  let shared = 0;
  const lim = Math.min(ap.length, bp.length);
  for (let i = 0; i < lim; i++) {
    if (ap[i] === bp[i]) shared += 1;
    else break;
  }
  return shared;
}

/**
 * Exact ultrametric tree distance: `0` if `a === b`, else `2^(-lcaDepth(a, b))`.
 * @param {string} a
 * @param {string} b
 * @returns {number}
 */
export function ultrametricDistance(a, b) {
  if (a === b) return 0;
  const depth = Math.min(lcaDepth(a, b), 52);
  return 2 ** -depth;
}

/**
 * Minimum ultrametric distance from `candidate` to any declared path or prefix.
 * @param {string} candidate
 * @param {string[]} declared
 * @returns {number}
 */
export function minUltrametricDistance(candidate, declared) {
  if (!declared || declared.length === 0) return 1;
  let best = 1;
  for (const decl of declared) {
    const trimmed = decl.replace(/\/+$/, "");
    if (candidate === trimmed || candidate.startsWith(`${trimmed}/`)) {
      return 0;
    }
    const d = ultrametricDistance(candidate, trimmed);
    if (d < best) best = d;
  }
  return best;
}

/**
 * Deterministic component identifier extracted from a canonical AEP repo path.
 * @param {string} canonicalPath
 * @returns {string}
 */
export function pathToComponent(canonicalPath) {
  const parts = canonicalPath.split("/").filter(Boolean);
  if (parts[0] === "AEP-Components" && parts.length >= 2) return parts[1];
  if (parts[0] === "AEP-Base-Node" && parts[1] === "AEP-Docks" && parts.length >= 3) {
    return `dock:${parts[2]}`;
  }
  if (parts[0] === "AEP-Base-Node" && parts[1] === "AEP-Registry") return "registry";
  if (parts[0] === "AEP-Base-Node") return "base-node";
  if (parts[0] === "AEP-CAWs-RustGvisor") return "caw";
  if (parts[0] === "AEP-Policy-System") return "policy-system";
  if (parts[0] === "AEP-User-Experience") return "user-experience";
  if (parts[0] === "AEP-Workspaces") return "workspaces";
  if (parts.length > 1) return parts[0];
  return "root";
}

/**
 * Finite weighted dependency graph with Tropical `(min, +)` shortest paths and Betti-0.
 */
export class DependencyGraph {
  constructor() {
    /** @type {Map<string, Map<string, number>>} */
    this.forward = new Map();
    /** @type {Map<string, Set<string>>} */
    this.undirected = new Map();
    /** @type {Set<string>} */
    this.nodes = new Set();
  }

  /** @returns {DependencyGraph} */
  static aepDefault() {
    /** @type {Array<[string, string]>} */
    const edges = [
      ["intent-ledger", "intent"],
      ["intent-ledger", "lattice-memory"],
      ["intent-ledger", "evidence-ledger"],
      ["intent-ledger", "hyperlattice"],
      ["intent-ledger", "conformance"],
      ["intent-ledger", "registry"],
      ["intent-ledger", "user-experience"],
      ["intent-ledger", "root"],
      ["intent", "policy-engine"],
      ["intent", "registry"],
      ["agentmesh", "identity"],
      ["agentmesh", "lattice-channels"],
      ["agentmesh", "lattice-crypto"],
      ["agentmesh", "base-node"],
      ["agentmesh", "conformance"],
      ["identity", "proof-bundle"],
      ["identity", "verification"],
      ["base-node", "admit"],
      ["base-node", "envelope"],
      ["base-node", "evidence-ledger"],
      ["base-node", "lattice-memory"],
      ["base-node", "lattice-channels"],
      ["base-node", "conformance"],
      ["base-node", "dock:ucb"],
      ["graph-engine", "envelope"],
      ["graph-engine", "lattice-memory"],
      ["model-gateway", "economics"],
      ["model-gateway", "scanners"],
      ["caw", "base-node"],
      ["caw", "gap"],
      ["conformance", "user-experience"],
      ["registry", "root"],
    ];
    const g = new DependencyGraph();
    for (const [a, b] of edges) g.addUndirectedEdge(a, b, 1);
    return g;
  }

  /** @param {string} node */
  addNode(node) {
    this.nodes.add(node);
    if (!this.forward.has(node)) this.forward.set(node, new Map());
    if (!this.undirected.has(node)) this.undirected.set(node, new Set());
  }

  /**
   * @param {string} from
   * @param {string} to
   * @param {number} [weight]
   */
  addEdge(from, to, weight = 1) {
    const w = Math.max(1, Math.trunc(weight));
    this.addNode(from);
    this.addNode(to);
    const adj = this.forward.get(from);
    if (adj) {
      const prev = adj.get(to);
      if (prev === undefined || w < prev) adj.set(to, w);
    }
    this.undirected.get(from)?.add(to);
    this.undirected.get(to)?.add(from);
  }

  /**
   * @param {string} a
   * @param {string} b
   * @param {number} [weight]
   */
  addUndirectedEdge(a, b, weight = 1) {
    this.addEdge(a, b, weight);
    this.addEdge(b, a, weight);
  }

  /**
   * Tropical `(min, +)` shortest paths from `source`.
   * @param {string} source
   * @returns {Map<string, number>}
   */
  tropicalDistancesFrom(source) {
    /** @type {Map<string, number>} */
    const dist = new Map();
    if (!this.nodes.has(source)) return dist;
    dist.set(source, 0);
    const unvisited = new Set(Array.from(this.nodes).sort());

    while (unvisited.size > 0) {
      /** @type {string | null} */
      let u = null;
      let best = Number.POSITIVE_INFINITY;
      for (const n of unvisited) {
        const d = dist.get(n);
        if (d !== undefined && d < best) {
          best = d;
          u = n;
        }
      }
      if (u === null) break;
      unvisited.delete(u);
      const adj = this.forward.get(u);
      if (adj) {
        for (const [v, w] of adj.entries()) {
          const cand = best + w;
          const cur = dist.get(v);
          if (cur === undefined || cand < cur) dist.set(v, cand);
        }
      }
    }
    return dist;
  }

  /**
   * @param {string} src
   * @param {string} dst
   * @returns {number | null}
   */
  tropicalDistance(src, dst) {
    if (src === dst) return 0;
    const d = this.tropicalDistancesFrom(src).get(dst);
    return d === undefined ? null : d;
  }

  /**
   * 0-th Betti number (connected components of induced subgraph over `subset`).
   * @param {Iterable<string>} subsetIterable
   * @returns {number}
   */
  betti0(subsetIterable) {
    const subset = new Set(subsetIterable);
    if (subset.size === 0) return 0;
    /** @type {Set<string>} */
    const visited = new Set();
    let count = 0;
    for (const node of Array.from(subset).sort()) {
      if (visited.has(node)) continue;
      count += 1;
      const queue = [node];
      visited.add(node);
      while (queue.length > 0) {
        const cur = queue.shift();
        if (cur === undefined) break;
        const nbs = this.undirected.get(cur);
        if (nbs) {
          for (const nb of nbs) {
            if (subset.has(nb) && !visited.has(nb)) {
              visited.add(nb);
              queue.push(nb);
            }
          }
        }
      }
    }
    return count;
  }
}

/**
 * Public Complete-Lattice Morpho-Logic Structuring Element `B subseteq U x U`.
 */
export class StructuringElement {
  /**
   * @param {Iterable<string>} universe
   * @param {Map<string, Set<string>>} relation
   */
  constructor(universe, relation) {
    /** @type {Set<string>} */
    this.universe = new Set(universe);
    /** @type {Map<string, Set<string>>} */
    this.relation = new Map();
    for (const [k, vs] of relation.entries()) {
      this.universe.add(k);
      for (const v of vs) this.universe.add(v);
    }
    for (const u of Array.from(this.universe).sort()) {
      this.relation.set(u, new Set(relation.get(u) ?? []));
    }
  }

  /**
   * @param {DependencyGraph} graph
   * @param {Iterable<string>} extraNodes
   * @param {number} [stepRadius]
   * @param {boolean} [reflexive]
   * @returns {StructuringElement}
   */
  static fromGraph(graph, extraNodes = [], stepRadius = 1, reflexive = true) {
    const universe = new Set(graph.nodes);
    for (const n of extraNodes) universe.add(n);
    /** @type {Map<string, Set<string>>} */
    const relation = new Map();
    for (const u of universe) {
      /** @type {Set<string>} */
      const targets = new Set();
      if (reflexive) targets.add(u);
      if (stepRadius > 0) {
        for (const [v, dist] of graph.tropicalDistancesFrom(u).entries()) {
          if (dist <= stepRadius && (reflexive || dist > 0)) {
            targets.add(v);
          }
        }
      }
      relation.set(u, targets);
    }
    return new StructuringElement(universe, relation);
  }

  /** @param {Iterable<string>} x @returns {Set<string>} */
  dilate(x) {
    /** @type {Set<string>} */
    const out = new Set();
    for (const elem of x) {
      const targets = this.relation.get(elem);
      if (targets) {
        for (const y of targets) out.add(y);
      }
    }
    return out;
  }

  /** @param {Iterable<string>} y @returns {Set<string>} */
  erode(y) {
    const ySet = new Set(y);
    /** @type {Set<string>} */
    const out = new Set();
    for (const x of this.universe) {
      const targets = this.relation.get(x);
      let ok = true;
      if (targets) {
        for (const t of targets) {
          if (!ySet.has(t)) {
            ok = false;
            break;
          }
        }
      }
      if (ok) out.add(x);
    }
    return out;
  }

  /** @param {Iterable<string>} x @returns {Set<string>} */
  close(x) {
    return this.erode(this.dilate(x));
  }

  /** @param {Iterable<string>} x @returns {Set<string>} */
  open(x) {
    return this.dilate(this.erode(x));
  }

  /**
   * @param {Iterable<string>} x
   * @param {number} steps
   * @returns {Set<string>}
   */
  dilateSteps(x, steps) {
    /** @type {Set<string>} */
    let cur = new Set();
    for (const e of x) {
      if (this.universe.has(e)) cur.add(e);
    }
    for (let s = 0; s < steps; s++) {
      const next = this.dilate(cur);
      if (setsEqual(next, cur)) break;
      cur = next;
    }
    return cur;
  }

  /**
   * @param {Iterable<string>} declared
   * @param {Iterable<string>} actual
   * @param {number} maxSteps
   * @returns {number | null}
   */
  morphologicalDistance(declared, actual, maxSteps) {
    const act = new Set(actual);
    if (act.size === 0) return 0;
    const dec = new Set(declared);
    if (dec.size === 0) return null;
    /** @type {Set<string>} */
    let frontier = new Set();
    for (const e of dec) {
      if (this.universe.has(e)) frontier.add(e);
    }
    if (isSubset(act, frontier)) return 0;
    for (let step = 1; step <= maxSteps; step++) {
      const next = this.dilate(frontier);
      if (isSubset(act, next)) return step;
      if (setsEqual(next, frontier)) return null;
      frontier = next;
    }
    return null;
  }

  /**
   * @param {Iterable<string>} declared
   * @param {Iterable<string>} actual
   * @param {number} [allowanceSteps]
   * @param {number} [maxDistanceSteps]
   */
  evaluate(declared, actual, allowanceSteps = 1, maxDistanceSteps = 6) {
    const dec = new Set(declared);
    const act = new Set(actual);
    const envelope = this.dilateSteps(dec, allowanceSteps);
    const eroded = this.erode(dec);
    const closed = this.close(dec);
    const opened = this.open(dec);
    const breached = Array.from(act)
      .filter((a) => !envelope.has(a))
      .sort();
    const dist = this.morphologicalDistance(dec, act, Math.max(maxDistanceSteps, allowanceSteps));
    return {
      declared: Array.from(dec).sort(),
      actual: Array.from(act).sort(),
      allowance_steps: allowanceSteps,
      dilated_envelope: Array.from(envelope).sort(),
      eroded_core: Array.from(eroded).sort(),
      closed_hull: Array.from(closed).sort(),
      opened_core: Array.from(opened).sort(),
      breached,
      within_envelope: breached.length === 0,
      morphological_distance: dist,
    };
  }
}

/**
 * Bounded-Window Formal Concept Analysis (Ganter & Wille 1999).
 */
export class FormalContext {
  /** @param {number} [maxWindow] */
  constructor(maxWindow = DEFAULT_FCA_WINDOW) {
    this.maxWindow = Math.max(1, maxWindow);
    /** @type {string[]} */
    this.objects = [];
    /** @type {string[]} */
    this.attributes = [];
    /** @type {Array<Set<string>>} */
    this.rows = [];
  }

  /**
   * @param {string} objectId
   * @param {Iterable<string>} attrs
   */
  addObject(objectId, attrs) {
    if (this.objects.length >= this.maxWindow) {
      this.objects.shift();
      this.rows.shift();
    }
    this.objects.push(objectId);
    this.rows.push(new Set(attrs));
    /** @type {Set<string>} */
    const all = new Set();
    for (const row of this.rows) {
      for (const a of row) all.add(a);
    }
    this.attributes = Array.from(all).sort();
  }

  /** @param {Iterable<string>} attrs @returns {Set<number>} */
  extentIndices(attrs) {
    const target = new Set(attrs);
    /** @type {Set<number>} */
    const out = new Set();
    for (let i = 0; i < this.rows.length; i++) {
      if (isSubset(target, this.rows[i])) out.add(i);
    }
    return out;
  }

  /** @param {Iterable<number>} indices @returns {Set<string>} */
  intentOfIndices(indices) {
    const arr = Array.from(indices);
    if (arr.length === 0) return new Set(this.attributes);
    /** @type {Set<string>} */
    let acc = new Set(this.rows[arr[0]] ?? []);
    for (let i = 1; i < arr.length; i++) {
      const row = this.rows[arr[i]];
      if (!row) {
        acc.clear();
        break;
      }
      acc = new Set(Array.from(acc).filter((a) => row.has(a)));
    }
    return acc;
  }

  /** @param {Iterable<string>} attrs @returns {Set<string>} */
  closeAttributes(attrs) {
    return this.intentOfIndices(this.extentIndices(attrs));
  }

  /**
   * Deterministic Ganter NextClosure concept extraction bounded by `maxConcepts`.
   * @param {number} [maxConcepts]
   */
  extractConcepts(maxConcepts = DEFAULT_FCA_MAX_CONCEPTS) {
    const cap = Math.max(1, maxConcepts);
    /** @type {Array<{ extent: string[], intent: string[] }>} */
    const concepts = [];
    if (this.objects.length === 0) return concepts;

    let current = this.closeAttributes([]);
    for (;;) {
      const extIdx = Array.from(this.extentIndices(current)).sort((a, b) => a - b);
      concepts.push({
        extent: extIdx.map((i) => this.objects[i]),
        intent: Array.from(current).sort(),
      });
      if (concepts.length >= cap || current.size === this.attributes.length) break;
      const next = this._nextClosedSet(current);
      if (!next) break;
      current = next;
    }
    return concepts;
  }

  /** @param {Set<string>} a @returns {Set<string> | null} */
  _nextClosedSet(a) {
    for (let i = this.attributes.length - 1; i >= 0; i--) {
      const attrI = this.attributes[i];
      if (a.has(attrI)) continue;
      /** @type {Set<string>} */
      const cand = new Set();
      for (let j = 0; j < i; j++) {
        if (a.has(this.attributes[j])) cand.add(this.attributes[j]);
      }
      cand.add(attrI);
      const closed = this.closeAttributes(cand);
      let valid = true;
      for (let j = 0; j < i; j++) {
        const m = this.attributes[j];
        if (closed.has(m) && !cand.has(m)) {
          valid = false;
          break;
        }
      }
      if (valid) return closed;
    }
    return null;
  }

  /**
   * @param {Iterable<string>} observedIterable
   * @param {number} [minSupport]
   * @param {number} [maxConcepts]
   */
  evaluateImplications(
    observedIterable,
    minSupport = 2,
    maxConcepts = DEFAULT_FCA_MAX_CONCEPTS,
  ) {
    const observed = new Set(observedIterable);
    if (this.objects.length === 0 || observed.size === 0) {
      return {
        observed: Array.from(observed).sort(),
        closure: Array.from(observed).sort(),
        missing_implied: [],
        supporting_intents: [],
        support_count: 0,
        nearest_concept_intent: [],
        concept_jaccard_distance: this.objects.length === 0 ? 0 : 1,
        context_size: this.objects.length,
      };
    }

    const directExt = this.extentIndices(observed);
    /** @type {Set<string>} */
    let closure;
    /** @type {Set<number>} */
    let supportExt;
    if (directExt.size >= minSupport) {
      closure = this.intentOfIndices(directExt);
      supportExt = directExt;
    } else {
      closure = new Set(observed);
      supportExt = new Set();
      for (const attr of observed) {
        const ext = this.extentIndices([attr]);
        if (ext.size >= minSupport) {
          for (const m of this.intentOfIndices(ext)) closure.add(m);
          for (const idx of ext) supportExt.add(idx);
        }
      }
    }

    const missingImplied = Array.from(closure)
      .filter((m) => !observed.has(m))
      .sort();
    const supportingIntents = Array.from(supportExt)
      .sort((a, b) => a - b)
      .map((i) => this.objects[i]);

    const concepts = this.extractConcepts(maxConcepts);
    let bestDist = 1;
    /** @type {string[]} */
    let bestIntent = [];
    for (const c of concepts) {
      if (c.intent.length === 0) continue;
      const cSet = new Set(c.intent);
      let inter = 0;
      for (const x of observed) {
        if (cSet.has(x)) inter += 1;
      }
      const uni = observed.size + cSet.size - inter;
      const dist = uni === 0 ? 0 : 1 - inter / uni;
      if (
        dist < bestDist ||
        (Math.abs(dist - bestDist) < Number.EPSILON &&
          c.intent.join("\0") < bestIntent.join("\0"))
      ) {
        bestDist = dist;
        bestIntent = c.intent;
      }
    }

    return {
      observed: Array.from(observed).sort(),
      closure: Array.from(closure).sort(),
      missing_implied: missingImplied,
      supporting_intents: supportingIntents,
      support_count: supportingIntents.length,
      nearest_concept_intent: bestIntent,
      concept_jaccard_distance: bestDist,
      context_size: this.objects.length,
    };
  }
}

/**
 * Full Dual-Galois commit-to-intent verification matching Rust `evaluate_commit_geometry`.
 * @param {{
 *   declaredPaths: string[],
 *   declaredComponents?: string[],
 *   actualPaths: string[],
 *   repoRoot?: string | null,
 *   graph?: DependencyGraph,
 *   fcaContext?: FormalContext,
 *   allowanceSteps?: number,
 *   maxDistanceSteps?: number,
 *   maxBetti0?: number,
 *   fcaMinSupport?: number,
 *   fcaMaxConcepts?: number,
 * }} params
 */
export function evaluateCommitGeometry(params) {
  const graph = params.graph ?? DependencyGraph.aepDefault();
  const fcaContext = params.fcaContext ?? new FormalContext();
  const allowanceSteps = params.allowanceSteps ?? 1;
  const maxDistanceSteps = params.maxDistanceSteps ?? 6;
  const maxBetti0 = params.maxBetti0 ?? 1;
  const fcaMinSupport = params.fcaMinSupport ?? 2;
  const fcaMaxConcepts = params.fcaMaxConcepts ?? DEFAULT_FCA_MAX_CONCEPTS;
  const repoRoot = params.repoRoot ?? null;

  /** @type {string[]} */
  const normDeclared = [];
  /** @type {Set<string>} */
  const declaredSet = new Set(params.declaredComponents ?? []);
  for (const p of params.declaredPaths) {
    const norm = normalizeRepoPath(p, repoRoot);
    declaredSet.add(pathToComponent(norm));
    normDeclared.push(norm);
  }

  /** @type {string[]} */
  const normActual = [];
  /** @type {string[]} */
  const deniedPaths = [];
  /** @type {Set<string>} */
  const actualSet = new Set();
  for (const p of params.actualPaths) {
    try {
      const norm = normalizeRepoPath(p, repoRoot);
      actualSet.add(pathToComponent(norm));
      normActual.push(norm);
    } catch {
      deniedPaths.push(p);
    }
  }

  let maxUltra = 0;
  if (deniedPaths.length > 0) {
    maxUltra = 1;
  } else {
    for (const p of normActual) {
      const d = minUltrametricDistance(p, normDeclared);
      if (d > maxUltra) maxUltra = d;
    }
  }

  const extraNodes = new Set([...declaredSet, ...actualSet]);
  const se = StructuringElement.fromGraph(graph, extraNodes, 1, true);
  const morpho = se.evaluate(declaredSet, actualSet, allowanceSteps, maxDistanceSteps);
  const betti0 = graph.betti0(actualSet);
  const fca = fcaContext.evaluateImplications(actualSet, fcaMinSupport, fcaMaxConcepts);

  /** @type {string[]} */
  const reasons = [];
  if (deniedPaths.length > 0) {
    reasons.push(`path containment DENY on miss: ${JSON.stringify(deniedPaths)}`);
  }
  if (!morpho.within_envelope) {
    reasons.push(
      `morpho-logic envelope breach: ${JSON.stringify(morpho.breached)} outside delta^${allowanceSteps}(I)`,
    );
  }
  if (betti0 > maxBetti0) {
    reasons.push(`split-cluster commit detected: betti_0=${betti0} exceeds max_betti_0=${maxBetti0}`);
  }

  return {
    geometry: GEOMETRY_ID,
    allowed: reasons.length === 0,
    reasons,
    normalized_declared_paths: normDeclared,
    normalized_actual_paths: normActual,
    denied_paths: deniedPaths,
    max_ultrametric_distance: maxUltra,
    betti_0: betti0,
    morpho,
    fca,
  };
}

/**
 * @template T
 * @param {Set<T>} a
 * @param {Set<T>} b
 */
function isSubset(a, b) {
  for (const x of a) {
    if (!b.has(x)) return false;
  }
  return true;
}

/**
 * @template T
 * @param {Set<T>} a
 * @param {Set<T>} b
 */
function setsEqual(a, b) {
  if (a.size !== b.size) return false;
  return isSubset(a, b);
}
