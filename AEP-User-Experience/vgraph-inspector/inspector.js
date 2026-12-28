// @ts-check
"use strict";

/* Zero-eval interactive 2D SVG and Canvas2D Visual GAP Studio for AEP 2.9.
   Parses, verifies (matching aep-vgraph-ir invariants), expands macros, edits,
   drags, renders and exports canonical Visual GAP (.gap, schema gap.aep.vgraph.v1)
   topologies as well as aep-workspace graph-export projections. */

/**
 * @typedef {{ name: string, dataType: string, mode: string, taint: string, authority: string }} RawPin
 * @typedef {{
 *   id: string,
 *   title: string,
 *   kind: string,
 *   componentRef: string | null,
 *   macroName: string | null,
 *   capabilityBinding: string | null,
 *   fuelLimit: number | null,
 *   maxIterations: number | null,
 *   spendMicro: number | null,
 *   requiredAuthorities: string[],
 *   witImports: string[],
 *   x: number,
 *   y: number,
 *   inputs: RawPin[],
 *   outputs: RawPin[]
 * }} RawNode
 * @typedef {{
 *   id: string,
 *   fromNode: string,
 *   fromPin: string,
 *   toNode: string,
 *   toPin: string,
 *   linear: boolean,
 *   rawHttp: boolean,
 *   leaseId: string | null,
 *   policyLabel: string | null
 * }} RawEdge
 * @typedef {{
 *   sourceNode: string,
 *   authority: string,
 *   scope: string,
 *   maxSpendMicro: number | null,
 *   allowedConsumers: Set<string>
 * }} RawBoundary
 * @typedef {{
 *   name: string,
 *   maxDepth: number,
 *   exposedInputs: RawPin[],
 *   exposedOutputs: RawPin[],
 *   nodes: RawNode[],
 *   edges: RawEdge[]
 * }} RawMacroDef
 * @typedef {{
 *   topologyId: string,
 *   version: string,
 *   boundaries: RawBoundary[],
 *   macros: Map<string, RawMacroDef>,
 *   nodes: RawNode[],
 *   edges: RawEdge[]
 * }} RawTopology
 * @typedef {{ id: string, dir: string, deg: number, kind: string }} VisualPin
 * @typedef {{
 *   id: string,
 *   title: string,
 *   role: string,
 *   zone: string,
 *   metric: string,
 *   subMetric: string | undefined,
 *   usd: string,
 *   fuel: string,
 *   pinsSummary: string,
 *   cx: number,
 *   cy: number,
 *   r: number,
 *   accent: string,
 *   doubleRing: boolean,
 *   focal: boolean,
 *   pins: VisualPin[]
 * }} VisualNode
 * @typedef {{
 *   id: string,
 *   from: [string, string],
 *   to: [string, string],
 *   kind: string,
 *   label: string,
 *   c1: [number, number],
 *   c2: [number, number],
 *   labelPos: [number, number],
 *   pulses: number[],
 *   contourPlugT: number | undefined
 * }} VisualLink
 * @typedef {{
 *   topologyId: string,
 *   ceilingLabel: string,
 *   verdict: { allowed: boolean, label: string, reasons: string[] },
 *   contourBounds: { cx: number, cy: number, rx: number, ry: number },
 *   contourPath: string,
 *   nodes: VisualNode[],
 *   links: VisualLink[]
 * }} VisualModel
 * @typedef {{
 *   setAttribute(name: string, value: string): void,
 *   removeAttribute(name: string): void,
 *   appendChild(child: DomNodeLike): void,
 *   removeChild(child: DomNodeLike): void,
 *   addEventListener(type: string, fn: (ev: DomEventLike) => void): void,
 *   click?: () => void,
 *   getBoundingClientRect?: () => { left: number, top: number, width: number, height: number },
 *   getContext?: (kind: string) => CanvasCtxLike | null,
 *   firstChild: DomNodeLike | null,
 *   textContent: string | null,
 *   className: string,
 *   classList: { add(c: string): void, remove(c: string): void },
 *   value?: string,
 *   checked?: boolean,
 *   files?: ArrayLike<unknown>
 * }} DomNodeLike
 * @typedef {{ clientX: number, clientY: number }} DomEventLike
 * @typedef {{
 *   fillStyle: string,
 *   strokeStyle: string,
 *   lineWidth: number,
 *   textAlign: string,
 *   font: string,
 *   fillRect(x: number, y: number, w: number, h: number): void,
 *   beginPath(): void,
 *   arc(x: number, y: number, r: number, s: number, e: number): void,
 *   ellipse(x: number, y: number, rx: number, ry: number, rot: number, s: number, e: number): void,
 *   moveTo(x: number, y: number): void,
 *   lineTo(x: number, y: number): void,
 *   bezierCurveTo(x1: number, y1: number, x2: number, y2: number, x3: number, y3: number): void,
 *   fill(): void,
 *   stroke(): void,
 *   save(): void,
 *   restore(): void,
 *   setLineDash(segments: number[]): void,
 *   fillText(text: string, x: number, y: number): void
 * }} CanvasCtxLike
 * @typedef {{
 *   readyState: string,
 *   getElementById(id: string): DomNodeLike | null,
 *   createElement(tag: string): DomNodeLike,
 *   createElementNS(ns: string, tag: string): DomNodeLike,
 *   addEventListener(type: string, fn: () => void): void
 * }} DomDocumentLike
 * @typedef {{
 *   parseVisualGapDocument: (text: string) => VisualModel,
 *   loadDocumentText: (text: string) => void,
 *   exportCanonicalGap: () => string,
 *   addUnit: (id: string, kind: string) => boolean,
 *   deleteUnit: (id: string) => boolean,
 *   addPin: (nodeId: string, dir: string, name: string, dataType: string, mode: string, taint: string, authority: string) => boolean,
 *   addWire: (fromNode: string, fromPin: string, toNode: string, toPin: string, linear: boolean) => boolean,
 *   moveUnit: (nodeId: string, x: number, y: number) => boolean,
 *   EXAMPLES: { audit: string, loop: string, macro: string },
 *   DEFAULT_MODEL: VisualModel
 * }} StudioApi
 */

(function initVisualGapStudio() {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const W = 1460;
  const H = 640;
  const SPOKE = 26;
  const PIN_R = 6.5;
  const DEFAULT_MAX_CYCLES = 64;
  const MAX_MACRO_DEPTH = 8;
  const FORBIDDEN_WASI = [
    "wasi:filesystem/",
    "wasi:sockets/",
    "wasi:http/",
    "wasi:cli/environment",
  ];
  const VALID_DATA_TYPES = new Set([
    "bytes",
    "text",
    "integer",
    "boolean",
    "structured",
    "capability",
    "receipt",
  ]);
  const VALID_MODES = new Set(["stream", "barrier"]);
  const VALID_TAINTS = new Set(["public", "internal", "confidential", "untrusted_external"]);
  const VALID_AUTHORITIES = new Set(["none", "network", "filesystem", "spend", "secret", "process"]);
  const VALID_KINDS = new Set([
    "leaf_nodelet",
    "boundary_source",
    "boundary_sink",
    "declassifier",
    "macro_instance",
  ]);

  const EXAMPLES = {
    audit: [
      "schema_id: gap.aep.vgraph.v1",
      "kind: aep.visual.topology",
      "format: gap",
      "json: prohibited",
      "topology_id: example-audit-pipeline-v1",
      "version: 1.0.0",
      "boundary: source_node=cap-net | authority=network | scope=https://api.example.invalid/v1 | max_spend_micro_usd=1500000 | allowed_consumers=dispatch",
      "boundary: source_node=cap-spend | authority=spend | scope=usd-budget | max_spend_micro_usd=1000000 | allowed_consumers=dispatch",
      "node: id=cap-net | kind=boundary_source | x=210 | y=200",
      "pin_out: node=cap-net | name=net_cap | data_type=capability | mode=barrier | authority=network",
      "node: id=cap-spend | kind=boundary_source | x=210 | y=370",
      "pin_out: node=cap-spend | name=spend_cap | data_type=capability | mode=barrier | authority=spend",
      "node: id=ingest | kind=leaf_nodelet | component_ref=nodelet:ingest | fuel_limit=450000 | spend_cap_micro_usd=200000 | x=490 | y=455",
      "pin_out: node=ingest | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external",
      "node: id=declass | kind=declassifier | component_ref=gate:declassifier | fuel_limit=200000 | spend_cap_micro_usd=100000 | x=730 | y=455",
      "pin_in: node=declass | name=raw_in | data_type=text | mode=barrier | taint=untrusted_external",
      "pin_out: node=declass | name=clean_out | data_type=structured | mode=barrier | taint=internal",
      "node: id=dispatch | kind=leaf_nodelet | component_ref=nodelet:dispatch | fuel_limit=720000 | spend_cap_micro_usd=900000 | required_authorities=network,spend | wit_imports=aep:vgraph/clock@1.0.0 | x=965 | y=290",
      "pin_in: node=dispatch | name=net_cap | data_type=capability | mode=barrier | authority=network",
      "pin_in: node=dispatch | name=spend_cap | data_type=capability | mode=barrier | authority=spend",
      "pin_in: node=dispatch | name=payload | data_type=structured | mode=barrier | taint=internal",
      "pin_out: node=dispatch | name=receipt | data_type=receipt | mode=barrier | taint=internal",
      "node: id=admit-sink | kind=boundary_sink | component_ref=sink:evidence-ledger | fuel_limit=140000 | spend_cap_micro_usd=100000 | x=1250 | y=290",
      "pin_in: node=admit-sink | name=receipt | data_type=receipt | mode=barrier | taint=internal",
      "edge: id=e_raw | from_node=ingest | from_pin=raw_doc | to_node=declass | to_pin=raw_in",
      "edge: id=e_clean | from_node=declass | from_pin=clean_out | to_node=dispatch | to_pin=payload",
      "edge: id=e_net | from_node=cap-net | from_pin=net_cap | to_node=dispatch | to_pin=net_cap | linear_capability=true | capability_lease_id=lease-net-001",
      "edge: id=e_spend | from_node=cap-spend | from_pin=spend_cap | to_node=dispatch | to_pin=spend_cap | linear_capability=true | capability_lease_id=lease-spend-001",
      "edge: id=e_receipt | from_node=dispatch | from_pin=receipt | to_node=admit-sink | to_pin=receipt",
    ].join("\n"),
    loop: [
      "schema_id: gap.aep.vgraph.v1",
      "kind: aep.visual.topology",
      "format: gap",
      "json: prohibited",
      "topology_id: example-bounded-stream-loop-v1",
      "version: 1.0.0",
      "node: id=seed | kind=leaf_nodelet | component_ref=nodelet:seed | fuel_limit=120000 | x=260 | y=310",
      "pin_out: node=seed | name=init | data_type=structured | mode=stream | taint=internal",
      "node: id=planner | kind=leaf_nodelet | component_ref=nodelet:planner | fuel_limit=300000 | max_iterations=8 | x=590 | y=230",
      "pin_in: node=planner | name=seed_in | data_type=structured | mode=stream | taint=internal",
      "pin_in: node=planner | name=feedback | data_type=structured | mode=stream | taint=internal",
      "pin_out: node=planner | name=draft | data_type=structured | mode=stream | taint=internal",
      "node: id=critic | kind=leaf_nodelet | component_ref=nodelet:critic | fuel_limit=260000 | x=920 | y=360",
      "pin_in: node=critic | name=draft | data_type=structured | mode=stream | taint=internal",
      "pin_out: node=critic | name=feedback | data_type=structured | mode=stream | taint=internal",
      "pin_out: node=critic | name=approved | data_type=receipt | mode=barrier | taint=internal",
      "node: id=ledger | kind=boundary_sink | component_ref=sink:ledger | fuel_limit=100000 | x=1250 | y=360",
      "pin_in: node=ledger | name=approved | data_type=receipt | mode=barrier | taint=internal",
      "edge: id=e_init | from_node=seed | from_pin=init | to_node=planner | to_pin=seed_in",
      "edge: id=e_draft | from_node=planner | from_pin=draft | to_node=critic | to_pin=draft",
      "edge: id=e_feedback | from_node=critic | from_pin=feedback | to_node=planner | to_pin=feedback",
      "edge: id=e_commit | from_node=critic | from_pin=approved | to_node=ledger | to_pin=approved",
    ].join("\n"),
    macro: [
      "schema_id: gap.aep.vgraph.v1",
      "kind: aep.visual.topology",
      "format: gap",
      "json: prohibited",
      "topology_id: example-macro-declassify-v1",
      "version: 1.0.0",
      "macro_def: name=sanitize_stage | max_depth=3",
      "macro_pin_in: macro=sanitize_stage | name=raw_doc | data_type=text | mode=barrier | taint=untrusted_external",
      "macro_pin_out: macro=sanitize_stage | name=clean_doc | data_type=structured | mode=barrier | taint=internal",
      "macro_node: macro=sanitize_stage | id=scrub | kind=declassifier | fuel_limit=180000 | x=40 | y=0",
      "macro_node_pin_in: macro=sanitize_stage | node=scrub | name=raw | data_type=text | mode=barrier | taint=untrusted_external",
      "macro_node_pin_out: macro=sanitize_stage | node=scrub | name=clean | data_type=structured | mode=barrier | taint=internal",
      "macro_edge: macro=sanitize_stage | id=m_in | from_node=macro_in | from_pin=raw_doc | to_node=scrub | to_pin=raw",
      "macro_edge: macro=sanitize_stage | id=m_out | from_node=scrub | from_pin=clean | to_node=macro_out | to_pin=clean_doc",
      "node: id=intake | kind=leaf_nodelet | component_ref=nodelet:intake | fuel_limit=220000 | x=460 | y=310",
      "pin_out: node=intake | name=raw_doc | data_type=text | mode=stream | taint=untrusted_external",
      "node: id=stage1 | kind=macro_instance | macro_name=sanitize_stage | x=760 | y=310",
      "pin_in: node=stage1 | name=raw_doc | data_type=text | mode=barrier | taint=untrusted_external",
      "pin_out: node=stage1 | name=clean_doc | data_type=structured | mode=barrier | taint=internal",
      "node: id=archive | kind=boundary_sink | component_ref=sink:archive | fuel_limit=140000 | x=1220 | y=310",
      "pin_in: node=archive | name=clean_doc | data_type=structured | mode=barrier | taint=internal",
      "edge: id=e1 | from_node=intake | from_pin=raw_doc | to_node=stage1 | to_pin=raw_doc",
      "edge: id=e2 | from_node=stage1 | from_pin=clean_doc | to_node=archive | to_pin=clean_doc",
    ].join("\n"),
  };

  /** @param {string} raw */
  function parseKvSegments(raw) {
    /** @type {Record<string, string>} */
    const out = {};
    for (const seg of raw.split("|")) {
      const part = seg.trim();
      if (!part) continue;
      const eq = part.indexOf("=");
      if (eq < 1) throw new Error("Expected key=value segment, found: " + part);
      const key = part.slice(0, eq).trim();
      if (Object.prototype.hasOwnProperty.call(out, key)) {
        throw new Error("Duplicate inline field: " + key);
      }
      out[key] = part.slice(eq + 1).trim();
    }
    return out;
  }

  /** @param {string | undefined} raw */
  function parseOptionalNonNegInt(raw) {
    if (raw === undefined || raw === "") return null;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < 0) throw new Error("Invalid integer: " + raw);
    return n;
  }

  /** @param {Record<string, string>} kv @param {string} field */
  function parsePinFromKv(kv, field) {
    const name = kv["name"];
    const dataType = (kv["data_type"] ?? "").toLowerCase();
    const mode = (kv["mode"] ?? "").toLowerCase();
    const taint = (kv["taint"] ?? "public").toLowerCase();
    const authority = (kv["authority"] ?? "none").toLowerCase();
    if (!name) throw new Error(field + " missing name");
    if (!VALID_DATA_TYPES.has(dataType)) throw new Error("Invalid pin data_type: " + dataType);
    if (!VALID_MODES.has(mode)) throw new Error("Invalid pin mode: " + mode);
    if (!VALID_TAINTS.has(taint)) throw new Error("Invalid pin taint: " + taint);
    if (!VALID_AUTHORITIES.has(authority)) throw new Error("Invalid pin authority: " + authority);
    return { name, dataType, mode, taint, authority };
  }

  /** @param {Record<string, string>} kv @returns {RawNode} */
  function parseNodeFromKv(kv) {
    const id = kv["id"];
    const kind = (kv["kind"] ?? "").toLowerCase();
    if (!id) throw new Error("node missing id");
    if (!VALID_KINDS.has(kind)) throw new Error("Invalid node kind: " + kind);
    const reqRaw = kv["required_authorities"] ?? "";
    const requiredAuthorities = reqRaw
      ? reqRaw
          .split(",")
          .map((s) => s.trim().toLowerCase())
          .filter((s) => s && s !== "none")
      : [];
    for (const a of requiredAuthorities) {
      if (!VALID_AUTHORITIES.has(a)) throw new Error("Invalid required authority: " + a);
    }
    const witRaw = kv["wit_imports"] ?? "";
    const witImports = witRaw
      ? witRaw
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : [];
    const x = kv["x"] !== undefined ? Number(kv["x"]) : 0;
    const y = kv["y"] !== undefined ? Number(kv["y"]) : 0;
    return {
      id,
      title: kv["component_ref"] || id,
      kind,
      componentRef: kv["component_ref"] ?? null,
      macroName: kv["macro_name"] ?? null,
      capabilityBinding: kv["capability_binding"] ?? null,
      fuelLimit: parseOptionalNonNegInt(kv["fuel_limit"]),
      maxIterations: parseOptionalNonNegInt(kv["max_iterations"]),
      spendMicro: parseOptionalNonNegInt(kv["spend_cap_micro_usd"]),
      requiredAuthorities,
      witImports,
      x: Number.isFinite(x) ? Math.round(x) : 0,
      y: Number.isFinite(y) ? Math.round(y) : 0,
      inputs: [],
      outputs: [],
    };
  }

  /** @param {Record<string, string>} kv @returns {RawEdge} */
  function parseEdgeFromKv(kv) {
    if (!kv["id"] || !kv["from_node"] || !kv["from_pin"] || !kv["to_node"] || !kv["to_pin"]) {
      throw new Error("edge missing required endpoint fields");
    }
    return {
      id: kv["id"],
      fromNode: kv["from_node"],
      fromPin: kv["from_pin"],
      toNode: kv["to_node"],
      toPin: kv["to_pin"],
      linear: kv["linear_capability"] === "true",
      rawHttp: kv["raw_http"] === "true",
      leaseId: kv["capability_lease_id"] ?? null,
      policyLabel: kv["policy_label"] ?? null,
    };
  }

  /** @param {RawTopology} rawTopo @returns {RawTopology} */
  function expandMacrosInTopology(rawTopo) {
    const hasMacro = rawTopo.nodes.some((n) => n.kind === "macro_instance");
    if (!hasMacro) return rawTopo;

    /** @type {RawNode[]} */
    const flatNodes = [];
    /** @type {RawEdge[]} */
    const flatEdges = [];
    /** @type {Map<string, Array<{ node: string, pin: string }>>} */
    const inputRewires = new Map();
    /** @type {Map<string, { node: string, pin: string }>} */
    const outputRewires = new Map();

    /**
     * @param {RawNode} inst
     * @param {string} mName
     * @param {string} prefix
     * @param {number} depth
     * @param {Set<string>} stack
     */
    function expandOne(inst, mName, prefix, depth, stack) {
      if (depth > MAX_MACRO_DEPTH) throw new Error("MACRO EXPANSION DEPTH EXCEEDED");
      if (stack.has(mName)) throw new Error("RECURSIVE MACRO CYCLE: " + mName);
      const def = rawTopo.macros.get(mName);
      if (!def) throw new Error("UNKNOWN MACRO: " + mName);
      if (depth > Math.max(1, def.maxDepth || MAX_MACRO_DEPTH)) {
        throw new Error("MACRO DEPTH EXCEEDED FOR " + mName);
      }
      stack.add(mName);
      /** @type {Map<string, Array<{ node: string, pin: string }>>} */
      const nestedIn = new Map();
      /** @type {Map<string, { node: string, pin: string }>} */
      const nestedOut = new Map();

      for (const inner of def.nodes) {
        const nsId = prefix + "::" + inner.id;
        if (inner.kind === "macro_instance") {
          expandOne({ ...inner, id: nsId }, inner.macroName ?? "", nsId, depth + 1, stack);
        } else {
          flatNodes.push({
            ...inner,
            id: nsId,
            title: inner.title || inner.id,
            x: (inst.x || 0) + (inner.x || 0),
            y: (inst.y || 0) + (inner.y || 0),
            inputs: inner.inputs.map((p) => ({ ...p })),
            outputs: inner.outputs.map((p) => ({ ...p })),
            requiredAuthorities: [...inner.requiredAuthorities],
            witImports: [...inner.witImports],
          });
        }
      }

      for (const e of def.edges) {
        if (e.fromNode === "macro_in" && e.toNode === "macro_out") {
          throw new Error("DIRECT MACRO PASS-THROUGH UNSUPPORTED");
        }
        if (e.fromNode === "macro_in") {
          const tNs = prefix + "::" + e.toNode;
          const targets = nestedIn.get(tNs + "." + e.toPin) ?? [{ node: tNs, pin: e.toPin }];
          const key = inst.id + "." + e.fromPin;
          const prev = inputRewires.get(key) ?? [];
          prev.push(...targets);
          inputRewires.set(key, prev);
          continue;
        }
        if (e.toNode === "macro_out") {
          const sNs = prefix + "::" + e.fromNode;
          const src = nestedOut.get(sNs + "." + e.fromPin) ?? { node: sNs, pin: e.fromPin };
          outputRewires.set(inst.id + "." + e.toPin, src);
          continue;
        }
        const sNs = prefix + "::" + e.fromNode;
        const tNs = prefix + "::" + e.toNode;
        const src = nestedOut.get(sNs + "." + e.fromPin) ?? { node: sNs, pin: e.fromPin };
        const targets = nestedIn.get(tNs + "." + e.toPin) ?? [{ node: tNs, pin: e.toPin }];
        targets.forEach((tgt, idx) => {
          flatEdges.push({
            ...e,
            id: targets.length > 1 ? prefix + "::" + e.id + "#" + String(idx) : prefix + "::" + e.id,
            fromNode: src.node,
            fromPin: src.pin,
            toNode: tgt.node,
            toPin: tgt.pin,
          });
        });
      }
      stack.delete(mName);
    }

    for (const n of rawTopo.nodes) {
      if (n.kind === "macro_instance") {
        expandOne(n, n.macroName ?? "", n.id, 1, new Set());
      } else {
        flatNodes.push(n);
      }
    }

    for (const e of rawTopo.edges) {
      const src = outputRewires.get(e.fromNode + "." + e.fromPin) ?? {
        node: e.fromNode,
        pin: e.fromPin,
      };
      const targets = inputRewires.get(e.toNode + "." + e.toPin);
      if (targets && targets.length > 0) {
        targets.forEach((tgt, idx) => {
          flatEdges.push({
            ...e,
            id: targets.length > 1 ? e.id + "#" + String(idx) : e.id,
            fromNode: src.node,
            fromPin: src.pin,
            toNode: tgt.node,
            toPin: tgt.pin,
          });
        });
      } else {
        flatEdges.push({ ...e, fromNode: src.node, fromPin: src.pin });
      }
    }

    return { ...rawTopo, nodes: flatNodes, edges: flatEdges };
  }

  /**
   * Tarjan SCC + bounded Johnson cycle enumeration matching aep-vgraph-ir.
   * @param {number[][]} adj
   * @param {number} maxCycles
   */
  function findCyclesIndexed(adj, maxCycles) {
    const n = adj.length;
    let nextIdx = 0;
    /** @type {number[]} */
    const indices = new Array(n).fill(-1);
    /** @type {number[]} */
    const lowlink = new Array(n).fill(0);
    /** @type {boolean[]} */
    const onStack = new Array(n).fill(false);
    /** @type {number[]} */
    const stack = [];
    /** @type {number[][]} */
    const sccs = [];

    /** @param {number} v */
    function strongconnect(v) {
      const vIdx = nextIdx++;
      indices[v] = vIdx;
      lowlink[v] = vIdx;
      stack.push(v);
      onStack[v] = true;
      for (const w of adj[v] ?? []) {
        if (indices[w] === -1) {
          strongconnect(w);
          const lw = lowlink[w] ?? 0;
          const lv = lowlink[v] ?? 0;
          if (lw < lv) lowlink[v] = lw;
        } else if (onStack[w] && (indices[w] ?? 0) < (lowlink[v] ?? 0)) {
          lowlink[v] = indices[w] ?? 0;
        }
      }
      if (lowlink[v] === vIdx) {
        /** @type {number[]} */
        const comp = [];
        while (stack.length > 0) {
          const w = stack.pop();
          if (w === undefined) break;
          onStack[w] = false;
          comp.push(w);
          if (w === v) break;
        }
        comp.sort((a, b) => a - b);
        sccs.push(comp);
      }
    }
    for (let v = 0; v < n; v += 1) {
      if (indices[v] === -1) strongconnect(v);
    }

    /** @type {number[][]} */
    const cycles = [];
    /** @type {boolean[]} */
    const inComp = new Array(n).fill(false);
    /** @type {boolean[]} */
    const blocked = new Array(n).fill(false);
    /** @type {number[][]} */
    const bMap = Array.from({ length: n }, () => []);
    /** @type {number[]} */
    const path = [];

    /** @param {number} v @param {number} start */
    function circuit(v, start) {
      if (cycles.length >= maxCycles) return false;
      let found = false;
      path.push(v);
      blocked[v] = true;
      for (const w of adj[v] ?? []) {
        if (!inComp[w]) continue;
        if (cycles.length >= maxCycles) break;
        if (w === start) {
          cycles.push([...path, start]);
          found = true;
        } else if (!blocked[w] && circuit(w, start)) {
          found = true;
        }
      }
      if (found) {
        const uStack = [v];
        while (uStack.length > 0) {
          const curr = uStack.pop();
          if (curr === undefined) break;
          if (blocked[curr]) {
            blocked[curr] = false;
            const deps = bMap[curr];
            bMap[curr] = [];
            for (const d of deps ?? []) {
              if (blocked[d]) uStack.push(d);
            }
          }
        }
      } else {
        for (const w of adj[v] ?? []) {
          const bw = bMap[w];
          if (inComp[w] && bw && !bw.includes(v)) bw.push(v);
        }
      }
      path.pop();
      return found;
    }

    for (const comp of sccs) {
      if (cycles.length >= maxCycles) break;
      if (comp.length === 1) {
        const v = comp[0];
        if (v !== undefined && (adj[v] ?? []).includes(v)) cycles.push([v, v]);
        continue;
      }
      for (const u of comp) inComp[u] = true;
      for (let i = 0; i < comp.length; i += 1) {
        if (cycles.length >= maxCycles) break;
        const start = comp[i];
        if (start === undefined) continue;
        for (let j = i; j < comp.length; j += 1) {
          const u = comp[j];
          if (u !== undefined) {
            blocked[u] = false;
            bMap[u] = [];
          }
        }
        path.length = 0;
        circuit(start, start);
        inComp[start] = false;
      }
      for (const u of comp) inComp[u] = false;
    }
    return cycles;
  }

  /**
   * Full collect-all static verifier matching aep-vgraph-ir invariants.
   * @param {RawTopology} rawTopo
   * @returns {{ expanded: RawTopology, reasons: string[], hasBoundedLoop: boolean }}
   */
  function verifyRawTopology(rawTopo) {
    /** @type {string[]} */
    const reasons = [];
    /** @type {RawTopology} */
    let expanded;
    try {
      expanded = expandMacrosInTopology(rawTopo);
    } catch (err) {
      reasons.push(err instanceof Error ? err.message : String(err));
      return { expanded: rawTopo, reasons, hasBoundedLoop: false };
    }

    const sortedNodes = [...expanded.nodes].sort((a, b) => a.id.localeCompare(b.id));
    const n = sortedNodes.length;
    /** @type {Map<string, number>} */
    const idToIdx = new Map();
    /** @type {Map<string, RawPin>} */
    const inPins = new Map();
    /** @type {Map<string, RawPin>} */
    const outPins = new Map();

    sortedNodes.forEach((node, idx) => {
      idToIdx.set(node.id, idx);
      for (const p of node.inputs) inPins.set(String(idx) + ":" + p.name, p);
      for (const p of node.outputs) outPins.set(String(idx) + ":" + p.name, p);
      for (const wit of node.witImports) {
        const low = wit.toLowerCase();
        if (FORBIDDEN_WASI.some((pref) => low.startsWith(pref))) {
          reasons.push("FORBIDDEN WASI IMPORT " + wit + " ON " + node.id);
        }
      }
    });

    /** @type {number[][]} */
    const barrierAdj = Array.from({ length: n }, () => []);
    /** @type {number[][]} */
    const fullAdj = Array.from({ length: n }, () => []);
    /** @type {Map<string, { count: number, linear: boolean }>} */
    const pinOutCounts = new Map();
    /** @type {Map<string, Array<{ dst: number, edgeId: string, pin: string }>>} */
    const capOutgoing = new Map();
    /** @type {Set<string>} */
    const linearEdges = new Set();
    /** @type {Set<string>} */
    const linearNodes = new Set();
    /** @type {Array<[number, string]>} */
    const linearQueue = [];

    for (const e of expanded.edges) {
      if (e.rawHttp) reasons.push("RAW HTTP BYPASS ON " + e.id);
      if (e.linear) linearEdges.add(e.id);
      const src = idToIdx.get(e.fromNode);
      const dst = idToIdx.get(e.toNode);
      if (src === undefined || dst === undefined) {
        reasons.push("UNKNOWN ENDPOINT ON " + e.id);
        continue;
      }
      const fp = outPins.get(src + ":" + e.fromPin);
      const tp = inPins.get(dst + ":" + e.toPin);
      if (!fp || !tp) {
        reasons.push("UNKNOWN PIN ON " + e.id);
        continue;
      }
      if (fp.dataType !== tp.dataType) {
        reasons.push("PIN TYPE MISMATCH ON " + e.id);
      }
      if (fp.dataType === "capability" && fp.authority !== tp.authority) {
        reasons.push("AUTHORITY MISMATCH ON " + e.id);
      }
      const fullList = fullAdj[src];
      if (fullList && !fullList.includes(dst)) fullList.push(dst);
      const barList = barrierAdj[src];
      if (tp.mode !== "stream" && barList && !barList.includes(dst)) barList.push(dst);

      const pKey = e.fromNode + "." + e.fromPin;
      const cur = pinOutCounts.get(pKey) ?? { count: 0, linear: false };
      cur.count += 1;
      if (e.linear) cur.linear = true;
      pinOutCounts.set(pKey, cur);

      if (
        fp.dataType === "capability" &&
        tp.dataType === "capability" &&
        fp.authority === tp.authority &&
        fp.authority !== "none"
      ) {
        const ck = src + ":" + fp.authority;
        const list = capOutgoing.get(ck) ?? [];
        list.push({ dst, edgeId: e.id, pin: e.fromPin });
        capOutgoing.set(ck, list);
        if (e.linear && !linearNodes.has(dst + ":" + fp.authority)) {
          linearNodes.add(dst + ":" + fp.authority);
          linearQueue.push([dst, fp.authority]);
        }
      }
    }

    pinOutCounts.forEach((info, key) => {
      if (info.linear && info.count > 1) reasons.push("LINEAR FANOUT ON " + key);
    });

    while (linearQueue.length > 0) {
      const pair = linearQueue.shift();
      if (!pair) break;
      const [u, auth] = pair;
      const outList = capOutgoing.get(String(u) + ":" + auth) ?? [];
      if (outList.length > 1) {
        reasons.push("LINEAR RELAY FANOUT ON " + (sortedNodes[u]?.id ?? String(u)));
      }
      for (const item of outList) {
        linearEdges.add(item.edgeId);
        const nk = String(item.dst) + ":" + auth;
        if (!linearNodes.has(nk)) {
          linearNodes.add(nk);
          linearQueue.push([item.dst, auth]);
        }
      }
    }

    // Cycles: Barrier + Mixed Stream-Barrier + Unbounded Stream + Linear-in-Cycle + 64-limit
    const bCycles = findCyclesIndexed(barrierAdj, DEFAULT_MAX_CYCLES + 1);
    let truncated = bCycles.length > DEFAULT_MAX_CYCLES;
    const reportedBarrier = new Set();
    for (const c of bCycles.slice(0, DEFAULT_MAX_CYCLES)) {
      const text = c.map((i) => sortedNodes[i]?.id ?? String(i)).join(" -> ");
      reportedBarrier.add(text);
      reasons.push("BARRIER DEADLOCK: " + text);
    }

    const fCycles = findCyclesIndexed(fullAdj, DEFAULT_MAX_CYCLES + 1);
    if (fCycles.length > DEFAULT_MAX_CYCLES) truncated = true;
    if (truncated) reasons.push("CYCLE LIMIT EXCEEDED");

    let hasBoundedLoop = false;
    for (const c of fCycles.slice(0, DEFAULT_MAX_CYCLES)) {
      const names = c.map((i) => sortedNodes[i]?.id ?? String(i));
      const text = names.join(" -> ");
      let barrierHits = 0;
      let linEdge = null;
      for (let i = 0; i < names.length - 1; i += 1) {
        const u = names[i];
        const v = names[i + 1];
        if (!u || !v) continue;
        for (const e of expanded.edges) {
          if (e.fromNode !== u || e.toNode !== v) continue;
          if ((e.linear || linearEdges.has(e.id)) && !linEdge) linEdge = e.id;
          const dst = idToIdx.get(v);
          const tp = dst !== undefined ? inPins.get(String(dst) + ":" + e.toPin) : null;
          if (!tp || tp.mode !== "stream") barrierHits += 1;
        }
      }
      if (linEdge) {
        reasons.push("LINEAR CAPABILITY IN CYCLE: " + linEdge);
        continue;
      }
      if (barrierHits > 0) {
        if (!reportedBarrier.has(text)) {
          reportedBarrier.add(text);
          reasons.push("BARRIER DEADLOCK: " + text);
        }
        continue;
      }
      const hasBound = c.some((i) => {
        const mi = sortedNodes[i]?.maxIterations;
        return typeof mi === "number" && mi >= 1;
      });
      if (!hasBound) {
        reasons.push("UNBOUNDED STREAM CYCLE: " + text);
      } else {
        hasBoundedLoop = true;
      }
    }

    // Per-authority capability provenance, allowlists and spend ceilings
    /** @type {Map<string, RawBoundary>} */
    const declaredBounds = new Map();
    for (const b of expanded.boundaries) {
      const src = idToIdx.get(b.sourceNode);
      if (src === undefined) {
        reasons.push("UNKNOWN BOUNDARY SOURCE " + b.sourceNode);
        continue;
      }
      if (sortedNodes[src]?.kind !== "boundary_source") {
        reasons.push("NON-BOUNDARY SOURCE " + b.sourceNode);
        continue;
      }
      declaredBounds.set(String(src) + ":" + b.authority, b);
    }

    /** @type {Map<string, number>} */
    const pinProv = new Map();
    /** @type {Set<string>} */
    const visitedAuth = new Set();
    /** @type {Array<[number, string, number]>} */
    const authQueue = [];
    for (let idx = 0; idx < n; idx += 1) {
      const node = sortedNodes[idx];
      if (!node) continue;
      if (node.kind === "boundary_source") {
        for (const p of node.outputs) {
          if (p.dataType === "capability" && p.authority !== "none") {
            if (!declaredBounds.has(String(idx) + ":" + p.authority)) {
              reasons.push("UNDECLARED BOUNDARY " + p.authority.toUpperCase() + " ON " + node.id);
              continue;
            }
            authQueue.push([idx, p.authority, idx]);
          }
        }
      }
    }

    while (authQueue.length > 0) {
      const item = authQueue.shift();
      if (!item) break;
      const [u, auth, origin] = item;
      const vk = String(u) + ":" + auth;
      if (visitedAuth.has(vk)) continue;
      visitedAuth.add(vk);
      for (const edge of expanded.edges) {
        const s = idToIdx.get(edge.fromNode);
        const d = idToIdx.get(edge.toNode);
        if (s !== u || d === undefined) continue;
        const fp = outPins.get(String(s) + ":" + edge.fromPin);
        const tp = inPins.get(String(d) + ":" + edge.toPin);
        if (fp && tp && fp.dataType === "capability" && tp.dataType === "capability" && fp.authority === auth && tp.authority === auth) {
          const pk = String(d) + ":" + edge.toPin + ":" + auth;
          if (!pinProv.has(pk)) pinProv.set(pk, origin);
          if (!visitedAuth.has(String(d) + ":" + auth)) authQueue.push([d, auth, origin]);
        }
      }
    }

    /** @type {Map<string, Set<number>>} */
    const boundConsumers = new Map();
    for (const edge of expanded.edges) {
      const s = idToIdx.get(edge.fromNode);
      const d = idToIdx.get(edge.toNode);
      if (s === undefined || d === undefined) continue;
      const fp = outPins.get(String(s) + ":" + edge.fromPin);
      const tp = inPins.get(String(d) + ":" + edge.toPin);
      if (fp && tp && fp.dataType === "capability" && tp.dataType === "capability" && fp.authority === tp.authority && fp.authority !== "none") {
        if (!visitedAuth.has(String(s) + ":" + fp.authority)) {
          reasons.push("FORGED CAPABILITY EDGE " + edge.id);
        }
        const origin = pinProv.get(String(d) + ":" + edge.toPin + ":" + fp.authority);
        if (origin !== undefined) {
          const bk = String(origin) + ":" + fp.authority;
          const set = boundConsumers.get(bk) ?? new Set();
          set.add(d);
          boundConsumers.set(bk, set);
          const b = declaredBounds.get(bk);
          const dstId = sortedNodes[d]?.id ?? "";
          if (b && b.allowedConsumers.size > 0 && !b.allowedConsumers.has(dstId)) {
            reasons.push("CONSUMER NOT ALLOWED: " + dstId);
          }
        }
      }
    }

    boundConsumers.forEach((consumers, bk) => {
      const b = declaredBounds.get(bk);
      if (!b || b.maxSpendMicro === null) return;
      let sum = 0;
      for (const dst of consumers) {
        const dstNode = sortedNodes[dst];
        if (!dstNode) continue;
        const cap = dstNode.spendMicro;
        if (cap === null) {
          reasons.push("UNCAPPED SPEND CONSUMER: " + dstNode.id);
        } else {
          sum += cap;
        }
      }
      if (sum > b.maxSpendMicro) {
        reasons.push("BUDGET CEILING EXCEEDED ON " + b.sourceNode);
      }
    });

    for (let idx = 0; idx < n; idx += 1) {
      const node = sortedNodes[idx];
      if (!node) continue;
      for (const req of node.requiredAuthorities) {
        if (req === "none") continue;
        const ok = node.inputs.some(
          (p) =>
            p.dataType === "capability" &&
            p.authority === req &&
            pinProv.has(String(idx) + ":" + p.name + ":" + req),
        );
        if (!ok) {
          reasons.push("UNWIRED AUTHORITY " + req.toUpperCase() + " ON " + node.id);
        }
      }
    }

    // Transitive taint flow
    /** @type {boolean[]} */
    const untrusted = new Array(n).fill(false);
    /** @type {boolean[]} */
    const confidential = new Array(n).fill(false);
    for (let i = 0; i < n; i += 1) {
      const node = sortedNodes[i];
      if (!node || node.kind === "declassifier") continue;
      if (node.inputs.some((p) => p.taint === "untrusted_external")) untrusted[i] = true;
      if (node.inputs.some((p) => p.taint === "confidential")) confidential[i] = true;
    }
    const taintReported = new Set();
    for (const e of expanded.edges) {
      const s = idToIdx.get(e.fromNode);
      const d = idToIdx.get(e.toNode);
      if (s === undefined || d === undefined) continue;
      const fp = outPins.get(String(s) + ":" + e.fromPin);
      const tp = inPins.get(String(d) + ":" + e.toPin);
      if (!fp || !tp) continue;
      const dstDeclass = sortedNodes[d]?.kind === "declassifier";
      if (!dstDeclass && ((fp.taint === "untrusted_external" && tp.taint !== "untrusted_external") || (fp.taint === "confidential" && tp.taint === "public"))) {
        taintReported.add(e.id);
        reasons.push("TAINT ESCALATION ON " + e.id);
      }
      if (!dstDeclass) {
        if (fp.taint === "untrusted_external") untrusted[d] = true;
        if (fp.taint === "confidential") confidential[d] = true;
      }
    }
    let changed = true;
    while (changed) {
      changed = false;
      for (let u = 0; u < n; u += 1) {
        if (sortedNodes[u]?.kind === "declassifier") continue;
        for (const v of fullAdj[u] ?? []) {
          if (sortedNodes[v]?.kind === "declassifier") continue;
          if (untrusted[u] && !untrusted[v]) { untrusted[v] = true; changed = true; }
          if (confidential[u] && !confidential[v]) { confidential[v] = true; changed = true; }
        }
      }
    }
    for (const e of expanded.edges) {
      if (taintReported.has(e.id)) continue;
      const s = idToIdx.get(e.fromNode);
      const d = idToIdx.get(e.toNode);
      if (s === undefined || d === undefined) continue;
      if (sortedNodes[s]?.kind === "declassifier" || sortedNodes[d]?.kind === "declassifier") continue;
      const tp = inPins.get(String(d) + ":" + e.toPin);
      if (!tp) continue;
      if (untrusted[s] && tp.taint !== "untrusted_external") {
        reasons.push("TAINT ESCALATION ON " + e.id);
      } else if (confidential[s] && tp.taint === "public") {
        reasons.push("TAINT ESCALATION ON " + e.id);
      }
    }

    return { expanded, reasons, hasBoundedLoop };
  }

  /** @param {unknown} v @returns {Record<string, unknown> | null} */
  function asRecord(v) {
    return typeof v === "object" && v !== null && !Array.isArray(v)
      ? /** @type {Record<string, unknown>} */ (v)
      : null;
  }

  /** @param {unknown} v @param {string} fallback */
  function asStr(v, fallback) {
    return typeof v === "string" && v.length > 0 ? v : fallback;
  }

  /** @param {string} text @returns {RawTopology} */
  function parseRawTopologyDocument(text) {
    const trimmed = String(text || "").trim();
    if (!trimmed) throw new Error("Empty topology document");

    if (trimmed.startsWith("{")) {
      const parsed = /** @type {unknown} */ (JSON.parse(trimmed));
      const proj = asRecord(parsed);
      if (!proj) throw new Error("Unsupported JSON projection schema");
      if (proj["schema_id"] === "gap.aep.vgraph.v1" && typeof proj["gap_source"] === "string") {
        return parseRawTopologyDocument(proj["gap_source"]);
      }
      if (proj["schemaId"] !== "aep.workspace.vgraph-projection.v1" || !Array.isArray(proj["nodes"])) {
        throw new Error("Unsupported JSON projection schema");
      }
      /** @type {RawNode[]} */
      const nodes = proj["nodes"].map((rawN) => {
        const n = asRecord(rawN) ?? {};
        const rawIns = Array.isArray(n["inputs"]) ? n["inputs"] : [];
        const rawOuts = Array.isArray(n["outputs"]) ? n["outputs"] : [];
        /** @param {unknown} rawP @returns {RawPin} */
        const mapPin = (rawP) => {
          const p = asRecord(rawP) ?? {};
          return {
            name: asStr(p["name"], "pin"),
            dataType: asStr(p["dataType"], "bytes"),
            mode: asStr(p["mode"], "barrier"),
            taint: asStr(p["taint"], "public"),
            authority: asStr(p["authority"], "none"),
          };
        };
        const id = asStr(n["id"], "node");
        return {
          id,
          title: asStr(n["title"], id),
          kind: asStr(n["kind"], "leaf_nodelet"),
          componentRef: typeof n["title"] === "string" ? n["title"] : null,
          macroName: null,
          capabilityBinding: null,
          fuelLimit: typeof n["fuelUnits"] === "number" ? Math.round(n["fuelUnits"] * 1000) : null,
          maxIterations: null,
          spendMicro: typeof n["spendCapUsd"] === "number" ? Math.round(n["spendCapUsd"] * 1000000) : null,
          requiredAuthorities: [],
          witImports: [],
          x: typeof n["x"] === "number" ? Math.round(n["x"]) : 0,
          y: typeof n["y"] === "number" ? Math.round(n["y"]) : 0,
          inputs: rawIns.map(mapPin),
          outputs: rawOuts.map(mapPin),
        };
      });
      const rawEdges = Array.isArray(proj["edges"]) ? proj["edges"] : [];
      /** @type {RawEdge[]} */
      const edges = rawEdges.map((rawE) => {
        const e = asRecord(rawE) ?? {};
        return {
          id: asStr(e["id"], "edge"),
          fromNode: asStr(e["fromNode"], ""),
          fromPin: asStr(e["fromPin"], ""),
          toNode: asStr(e["toNode"], ""),
          toPin: asStr(e["toPin"], ""),
          linear: false,
          rawHttp: false,
          leaseId: null,
          policyLabel: null,
        };
      });
      /** @type {RawBoundary[]} */
      const boundaries = nodes
        .filter((n) => n.kind === "boundary_source")
        .map((n) => ({
          sourceNode: n.id,
          authority: n.outputs[0]?.authority ?? "filesystem",
          scope: "workspace",
          maxSpendMicro: n.spendMicro,
          allowedConsumers: new Set(),
        }));
      return {
        topologyId: asStr(proj["topologyId"], "workspace-projection"),
        version: "1.0.0",
        boundaries,
        macros: new Map(),
        nodes,
        edges,
      };
    }

    /** @type {Record<string, string>} */
    const headers = {};
    /** @type {RawBoundary[]} */
    const boundaries = [];
    /** @type {Map<string, RawMacroDef>} */
    const macros = new Map();
    /** @type {RawNode[]} */
    const nodes = [];
    /** @type {Map<string, number>} */
    const nodeIndex = new Map();
    /** @type {RawEdge[]} */
    const edges = [];

    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const colon = line.indexOf(":");
      if (colon < 1) throw new Error("Expected key: value line: " + line);
      const key = line.slice(0, colon).trim();
      const val = line.slice(colon + 1).trim();

      if (key === "schema_id" || key === "kind" || key === "format" || key === "json" || key === "topology_id" || key === "version") {
        if (headers[key] !== undefined) throw new Error("Duplicate header key: " + key);
        headers[key] = val;
      } else if (key === "boundary") {
        const kv = parseKvSegments(val);
        if (!kv["source_node"] || !kv["authority"] || !kv["scope"]) {
          throw new Error("boundary missing required fields");
        }
        const allowed = new Set(
          (kv["allowed_consumers"] ?? "")
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean),
        );
        boundaries.push({
          sourceNode: kv["source_node"],
          authority: kv["authority"].toLowerCase(),
          scope: kv["scope"],
          maxSpendMicro: parseOptionalNonNegInt(kv["max_spend_micro_usd"]),
          allowedConsumers: allowed,
        });
      } else if (key === "node") {
        const rec = parseNodeFromKv(parseKvSegments(val));
        if (nodeIndex.has(rec.id)) throw new Error("Duplicate node id: " + rec.id);
        nodeIndex.set(rec.id, nodes.length);
        nodes.push(rec);
      } else if (key === "pin_in" || key === "pin_out") {
        const kv = parseKvSegments(val);
        const pos = nodeIndex.get(kv["node"] ?? "");
        const targetNode = pos !== undefined ? nodes[pos] : undefined;
        if (!targetNode) throw new Error("Unknown node on pin: " + (kv["node"] ?? ""));
        const pin = parsePinFromKv(kv, key);
        if (key === "pin_in") targetNode.inputs.push(pin);
        else targetNode.outputs.push(pin);
      } else if (key === "edge") {
        edges.push(parseEdgeFromKv(parseKvSegments(val)));
      } else if (key === "macro_def") {
        const kv = parseKvSegments(val);
        if (!kv["name"]) throw new Error("macro_def missing name");
        macros.set(kv["name"], {
          name: kv["name"],
          maxDepth: parseOptionalNonNegInt(kv["max_depth"]) ?? MAX_MACRO_DEPTH,
          exposedInputs: [],
          exposedOutputs: [],
          nodes: [],
          edges: [],
        });
      } else if (key === "macro_pin_in" || key === "macro_pin_out") {
        const kv = parseKvSegments(val);
        const def = macros.get(kv["macro"] ?? "");
        if (!def) throw new Error("Unknown macro: " + (kv["macro"] ?? ""));
        const pin = parsePinFromKv(kv, key);
        if (key === "macro_pin_in") def.exposedInputs.push(pin);
        else def.exposedOutputs.push(pin);
      } else if (key === "macro_node") {
        const kv = parseKvSegments(val);
        const def = macros.get(kv["macro"] ?? "");
        if (!def) throw new Error("Unknown macro: " + (kv["macro"] ?? ""));
        def.nodes.push(parseNodeFromKv(kv));
      } else if (key === "macro_node_pin_in" || key === "macro_node_pin_out") {
        const kv = parseKvSegments(val);
        const def = macros.get(kv["macro"] ?? "");
        if (!def) throw new Error("Unknown macro: " + (kv["macro"] ?? ""));
        const inner = def.nodes.find((n) => n.id === kv["node"]);
        if (!inner) throw new Error("Unknown macro inner node: " + (kv["node"] ?? ""));
        const pin = parsePinFromKv(kv, key);
        if (key === "macro_node_pin_in") inner.inputs.push(pin);
        else inner.outputs.push(pin);
      } else if (key === "macro_edge") {
        const kv = parseKvSegments(val);
        const def = macros.get(kv["macro"] ?? "");
        if (!def) throw new Error("Unknown macro: " + (kv["macro"] ?? ""));
        def.edges.push(parseEdgeFromKv(kv));
      } else {
        throw new Error("Unknown Visual GAP key: " + key);
      }
    }

    if (headers["schema_id"] !== "gap.aep.vgraph.v1") {
      throw new Error("Missing or invalid schema_id (require gap.aep.vgraph.v1)");
    }
    if (headers["kind"] && headers["kind"] !== "aep.visual.topology") {
      throw new Error("Invalid kind (require aep.visual.topology)");
    }
    if (headers["format"] && headers["format"] !== "gap") {
      throw new Error("Invalid format (require gap)");
    }
    if (headers["json"] && headers["json"] !== "prohibited") {
      throw new Error("Raw JSON is prohibited");
    }
    if (nodes.length === 0) throw new Error("Visual GAP file contains zero nodes");

    return {
      topologyId: headers["topology_id"] || "visual-gap-topology",
      version: headers["version"] || "1.0.0",
      boundaries,
      macros,
      nodes,
      edges,
    };
  }

  /**
   * Emit canonical gap.aep.vgraph.v1 source text matching gap-vgraph emit_topology_gap.
   * @param {RawTopology} rawTopo
   */
  function emitCanonicalGap(rawTopo) {
    /** @type {string[]} */
    const lines = [
      "schema_id: gap.aep.vgraph.v1",
      "kind: aep.visual.topology",
      "format: gap",
      "json: prohibited",
      "topology_id: " + (rawTopo.topologyId || "visual-gap-topology"),
      "version: " + (rawTopo.version || "1.0.0"),
    ];
    for (const b of rawTopo.boundaries) {
      let row = "boundary: source_node=" + b.sourceNode + " | authority=" + b.authority + " | scope=" + b.scope;
      if (typeof b.maxSpendMicro === "number") row += " | max_spend_micro_usd=" + String(b.maxSpendMicro);
      if (b.allowedConsumers && b.allowedConsumers.size > 0) {
        row += " | allowed_consumers=" + Array.from(b.allowedConsumers).sort().join(",");
      }
      lines.push(row);
    }
    for (const def of rawTopo.macros.values()) {
      lines.push("macro_def: name=" + def.name + " | max_depth=" + String(def.maxDepth || MAX_MACRO_DEPTH));
      for (const p of def.exposedInputs) {
        lines.push(
          "macro_pin_in: macro=" + def.name + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority,
        );
      }
      for (const p of def.exposedOutputs) {
        lines.push(
          "macro_pin_out: macro=" + def.name + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority,
        );
      }
      for (const n of def.nodes) {
        let nr = "macro_node: macro=" + def.name + " | id=" + n.id + " | kind=" + n.kind;
        if (n.fuelLimit !== null) nr += " | fuel_limit=" + String(n.fuelLimit);
        if (n.x || n.y) nr += " | x=" + String(n.x) + " | y=" + String(n.y);
        lines.push(nr);
        for (const p of n.inputs) {
          lines.push("macro_node_pin_in: macro=" + def.name + " | node=" + n.id + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority);
        }
        for (const p of n.outputs) {
          lines.push("macro_node_pin_out: macro=" + def.name + " | node=" + n.id + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority);
        }
      }
      for (const e of def.edges) {
        lines.push("macro_edge: macro=" + def.name + " | id=" + e.id + " | from_node=" + e.fromNode + " | from_pin=" + e.fromPin + " | to_node=" + e.toNode + " | to_pin=" + e.toPin);
      }
    }
    for (const n of rawTopo.nodes) {
      let nr = "node: id=" + n.id + " | kind=" + n.kind;
      if (n.componentRef) nr += " | component_ref=" + n.componentRef;
      if (n.macroName) nr += " | macro_name=" + n.macroName;
      if (n.fuelLimit !== null) nr += " | fuel_limit=" + String(n.fuelLimit);
      if (n.maxIterations !== null) nr += " | max_iterations=" + String(n.maxIterations);
      if (n.spendMicro !== null) nr += " | spend_cap_micro_usd=" + String(n.spendMicro);
      if (n.requiredAuthorities.length > 0) nr += " | required_authorities=" + n.requiredAuthorities.join(",");
      if (n.witImports.length > 0) nr += " | wit_imports=" + n.witImports.join(",");
      if (n.x || n.y) nr += " | x=" + String(n.x) + " | y=" + String(n.y);
      lines.push(nr);
      for (const p of n.inputs) {
        lines.push("pin_in: node=" + n.id + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority);
      }
      for (const p of n.outputs) {
        lines.push("pin_out: node=" + n.id + " | name=" + p.name + " | data_type=" + p.dataType + " | mode=" + p.mode + " | taint=" + p.taint + " | authority=" + p.authority);
      }
    }
    for (const e of rawTopo.edges) {
      let er = "edge: id=" + e.id + " | from_node=" + e.fromNode + " | from_pin=" + e.fromPin + " | to_node=" + e.toNode + " | to_pin=" + e.toPin;
      if (e.linear) er += " | linear_capability=true";
      if (e.leaseId) er += " | capability_lease_id=" + e.leaseId;
      if (e.policyLabel) er += " | policy_label=" + e.policyLabel;
      if (e.rawHttp) er += " | raw_http=true";
      lines.push(er);
    }
    return lines.join("\n") + "\n";
  }

  /** @param {number | null | undefined} micro */
  function formatUsd(micro) {
    const n = Number(micro ?? 0);
    if (!Number.isFinite(n) || n <= 0) return "$0.00";
    return "$" + (n / 1000000).toFixed(2);
  }

  /** @param {number | null | undefined} fuel */
  function formatFuel(fuel) {
    const n = Number(fuel ?? 0);
    if (!Number.isFinite(n) || n <= 0) return "HOST GRANT";
    if (n >= 1000) return String(Math.round(n / 1000)) + "K FUEL";
    return String(n) + " FUEL";
  }

  /** @param {number} count @param {number} centerDeg @param {number} spanDeg */
  function distributeArcDegrees(count, centerDeg, spanDeg) {
    if (count <= 0) return [];
    if (count === 1) return [centerDeg];
    const step = spanDeg / (count - 1);
    const start = centerDeg - spanDeg / 2;
    const out = [];
    for (let i = 0; i < count; i += 1) out.push(Math.round(start + i * step));
    return out;
  }

  /** @param {VisualNode} node @param {VisualPin} pin */
  function pinGeom(node, pin) {
    const rad = (pin.deg * Math.PI) / 180;
    const cos = Math.cos(rad);
    const sin = Math.sin(rad);
    return {
      rx: node.cx + node.r * cos,
      ry: node.cy + node.r * sin,
      px: node.cx + (node.r + SPOKE) * cos,
      py: node.cy + (node.r + SPOKE) * sin,
    };
  }

  /**
   * @param {[number, number]} p0
   * @param {[number, number]} p1
   * @param {[number, number]} p2
   * @param {[number, number]} p3
   * @param {number} t
   * @returns {[number, number]}
   */
  function cubicPoint(p0, p1, p2, p3, t) {
    const mt = 1 - t;
    return [
      mt * mt * mt * p0[0] + 3 * mt * mt * t * p1[0] + 3 * mt * t * t * p2[0] + t * t * t * p3[0],
      mt * mt * mt * p0[1] + 3 * mt * mt * t * p1[1] + 3 * mt * t * t * p2[1] + t * t * t * p3[1],
    ];
  }

  /** @param {RawTopology} rawTopo @returns {VisualModel} */
  function buildVisualModelFromRaw(rawTopo) {
    const { expanded, reasons, hasBoundedLoop } = verifyRawTopology(rawTopo);
    const allowed = reasons.length === 0;
    const hasCustomCoords = expanded.nodes.some((n) => n.x > 0 || n.y > 0);

    /** @type {Array<RawNode & { cx: number, cy: number }>} */
    const positioned = [];
    if (hasCustomCoords) {
      expanded.nodes.forEach((n, idx) => {
        const cx = n.x > 0 ? Math.max(95, Math.min(W - 95, n.x)) : 240 + (idx % 5) * 230;
        const cy = n.y > 0 ? Math.max(120, Math.min(H - 95, n.y)) : 280 + Math.floor(idx / 5) * 140;
        positioned.push({ ...n, cx, cy });
      });
    } else {
      const bNodes = expanded.nodes.filter((n) => n.kind === "boundary_source");
      const sNodes = expanded.nodes.filter((n) => n.kind === "boundary_sink");
      const iNodes = expanded.nodes.filter((n) => n.kind !== "boundary_source" && n.kind !== "boundary_sink");
      /** @param {RawNode[]} list @param {number} cx @param {number} topY @param {number} botY */
      const placeCol = (list, cx, topY, botY) => {
        const step = list.length > 1 ? (botY - topY) / (list.length - 1) : 0;
        list.forEach((item, idx) => {
          const cy = list.length === 1 ? Math.round((topY + botY) / 2) : Math.round(topY + idx * step);
          positioned.push({ ...item, cx, cy });
        });
      };
      placeCol(bNodes, 225, 200, 440);
      if (iNodes.length <= 2) {
        placeCol(iNodes, 740, 230, 440);
      } else {
        const cols = Math.min(3, Math.ceil(Math.sqrt(iNodes.length)));
        const perCol = Math.ceil(iNodes.length / cols);
        for (let c = 0; c < cols; c += 1) {
          const slice = iNodes.slice(c * perCol, (c + 1) * perCol);
          const cx = Math.round(495 + (c * 465) / Math.max(1, cols - 1));
          placeCol(slice, cx, 230, 470);
        }
      }
      placeCol(sNodes, 1255, 220, 440);
    }

    let totalCeilingMicro = 0;
    for (const b of expanded.boundaries) totalCeilingMicro += Number(b.maxSpendMicro || 0);
    if (totalCeilingMicro === 0) {
      for (const n of positioned) totalCeilingMicro += Number(n.spendMicro || 0);
    }

    const nodes = positioned.map((n) => {
      const focal = n.inputs.length >= 2 && n.kind === "leaf_nodelet";
      const r = focal ? 72 : 58;
      const inDegs = distributeArcDegrees(n.inputs.length, 180, Math.min(92, Math.max(36, n.inputs.length * 32)));
      const outDegs = distributeArcDegrees(n.outputs.length, 0, Math.min(84, Math.max(32, n.outputs.length * 30)));
      /** @type {VisualPin[]} */
      const pins = [];
      n.inputs.forEach((p, i) => {
        pins.push({
          id: p.name,
          dir: "in",
          deg: inDegs[i] ?? 180,
          kind: p.dataType === "capability" ? "cap" : p.mode === "stream" ? "stream" : "barrier",
        });
      });
      n.outputs.forEach((p, i) => {
        pins.push({
          id: p.name,
          dir: "out",
          deg: outDegs[i] ?? 0,
          kind: p.dataType === "capability" ? "cap" : p.mode === "stream" ? "stream" : "barrier",
        });
      });
      const zone = n.kind === "boundary_source" ? "HOST BOUNDARY" : n.kind === "boundary_sink" ? "MERKLE SINK" : "CAW SANDBOX";
      const role =
        n.kind === "boundary_source"
          ? "GRANT"
          : n.kind === "boundary_sink"
            ? "LEDGER"
            : n.kind === "declassifier"
              ? "GATE"
              : n.inputs.length >= 2 && n.outputs.length >= 1
                ? "MIMO UNIT"
                : "NODELET";
      const accent = !allowed && n.kind === "leaf_nodelet" ? "#FF3B4E" : n.kind === "declassifier" || focal ? "#70E8FF" : n.kind === "leaf_nodelet" ? "#FFFFFF" : "#4DC8E0";
      const summary =
        (n.inputs.length ? n.inputs.map((p) => p.name).join(", ") + " " : "") +
        "->" +
        (n.outputs.length ? " " + n.outputs.map((p) => p.name).join(", ") : "");
      return {
        id: n.id,
        title: String(n.id).toUpperCase().slice(0, 14),
        role,
        zone,
        metric: formatUsd(n.spendMicro),
        subMetric: focal && n.fuelLimit ? formatFuel(n.fuelLimit) : undefined,
        usd: formatUsd(n.spendMicro) + " USD",
        fuel: formatFuel(n.fuelLimit),
        pinsSummary: summary,
        cx: n.cx,
        cy: n.cy,
        r,
        accent,
        doubleRing: focal || n.kind === "declassifier" || n.kind === "boundary_sink",
        focal,
        pins,
      };
    });

    const nodeMap = new Map(nodes.map((n) => [n.id, n]));
    const innerPositioned = nodes.filter((n) => n.zone === "CAW SANDBOX");
    let minX = 430;
    let maxX = 1040;
    let minY = 200;
    let maxY = 500;
    if (innerPositioned.length > 0) {
      minX = Math.min(...innerPositioned.map((n) => n.cx - n.r - 58));
      maxX = Math.max(...innerPositioned.map((n) => n.cx + n.r + 58));
      minY = Math.min(...innerPositioned.map((n) => n.cy - n.r - 56));
      maxY = Math.max(...innerPositioned.map((n) => n.cy + n.r + 56));
    }
    const cCx = Math.round((minX + maxX) / 2);
    const cCy = Math.round((minY + maxY) / 2);
    const cRx = Math.max(180, Math.round((maxX - minX) / 2));
    const cRy = Math.max(130, Math.round((maxY - minY) / 2));
    const contourPath =
      `M ${String(cCx - cRx)},${String(cCy)}` +
      ` A ${String(cRx)},${String(cRy)} 0 1,0 ${String(cCx + cRx)},${String(cCy)}` +
      ` A ${String(cRx)},${String(cRy)} 0 1,0 ${String(cCx - cRx)},${String(cCy)} Z`;

    const links = [];
    for (const e of expanded.edges) {
      const sn = nodeMap.get(e.fromNode);
      const tn = nodeMap.get(e.toNode);
      if (!sn || !tn) continue;
      const sp = sn.pins.find((p) => p.id === e.fromPin && p.dir === "out") ?? sn.pins[0];
      const tp = tn.pins.find((p) => p.id === e.toPin && p.dir === "in") ?? tn.pins[0];
      if (!sp || !tp) continue;
      const a = pinGeom(sn, sp);
      const b = pinGeom(tn, tp);
      const dx = Math.max(60, Math.abs(b.px - a.px) * 0.42);
      /** @type {[number, number]} */
      const c1 = [Math.round(a.px + dx), Math.round(a.py)];
      /** @type {[number, number]} */
      const c2 = [Math.round(b.px - dx), Math.round(b.py)];
      const mid = cubicPoint([a.px, a.py], c1, c2, [b.px, b.py], 0.5);
      const crosses = (sn.zone === "CAW SANDBOX") !== (tn.zone === "CAW SANDBOX");
      let contourPlugT = undefined;
      if (crosses) {
        let bestT = 0.5;
        let bestErr = 999;
        for (let step = 5; step <= 95; step += 1) {
          const t = step / 100;
          const pt = cubicPoint([a.px, a.py], c1, c2, [b.px, b.py], t);
          const norm = Math.pow((pt[0] - cCx) / cRx, 2) + Math.pow((pt[1] - cCy) / cRy, 2);
          const err = Math.abs(norm - 1);
          if (err < bestErr) { bestErr = err; bestT = t; }
        }
        contourPlugT = bestT;
      }
      links.push({
        id: e.id,
        from: /** @type {[string, string]} */ ([sn.id, sp.id]),
        to: /** @type {[string, string]} */ ([tn.id, tp.id]),
        kind: tp.kind,
        label: e.fromPin.toUpperCase(),
        c1,
        c2,
        labelPos: /** @type {[number, number]} */ ([Math.round(mid[0]), Math.round(mid[1] - 16)]),
        pulses: [0.5],
        contourPlugT,
      });
    }

    return {
      topologyId: rawTopo.topologyId,
      ceilingLabel: "CEILING " + formatUsd(totalCeilingMicro) + " USD",
      verdict: {
        allowed,
        label: allowed
          ? hasBoundedLoop
            ? "VERIFIED BOUNDED LOOP"
            : "ACYCLIC ALLOW"
          : "DENY: " + (reasons[0] ?? "INVALID"),
        reasons,
      },
      contourBounds: { cx: cCx, cy: cCy, rx: cRx, ry: cRy },
      contourPath,
      nodes,
      links,
    };
  }

  /** @param {string} text */
  function parseVisualGapDocument(text) {
    const rawTopo = parseRawTopologyDocument(text);
    return buildVisualModelFromRaw(rawTopo);
  }

  const DEFAULT_RAW = parseRawTopologyDocument(EXAMPLES.audit);
  const DEFAULT_MODEL = buildVisualModelFromRaw(DEFAULT_RAW);

  /** @type {{ raw: RawTopology, model: VisualModel, selectedId: string, mode: string, draggingId: string | null }} */
  const state = {
    raw: DEFAULT_RAW,
    model: DEFAULT_MODEL,
    selectedId: "dispatch",
    mode: "svg",
    draggingId: null,
  };

  function rebuildAndRender() {
    state.model = buildVisualModelFromRaw(state.raw);
    if (!state.model.nodes.some((n) => n.id === state.selectedId)) {
      state.selectedId = state.model.nodes[0]?.id ?? "";
    }
    updateSidebar();
    renderActive();
  }

  /** @param {string} id @param {string} kind */
  function addUnit(id, kind) {
    const cleanId = String(id || "").trim().replace(/[^a-zA-Z0-9_-]/g, "_");
    if (!cleanId || state.raw.nodes.some((n) => n.id === cleanId)) return false;
    const nodeKind = VALID_KINDS.has(kind) ? kind : "leaf_nodelet";
    const x = nodeKind === "boundary_source" ? 210 : nodeKind === "boundary_sink" ? 1250 : 720;
    const y = 220 + ((state.raw.nodes.length * 75) % 280);
    state.raw.nodes.push({
      id: cleanId,
      title: cleanId,
      kind: nodeKind,
      componentRef: "nodelet:" + cleanId,
      macroName: null,
      capabilityBinding: null,
      fuelLimit: nodeKind === "boundary_source" ? null : 250000,
      maxIterations: null,
      spendMicro: nodeKind === "boundary_source" ? null : 100000,
      requiredAuthorities: [],
      witImports: [],
      x,
      y,
      inputs: nodeKind === "boundary_source" ? [] : [{ name: "inp", dataType: "structured", mode: "barrier", taint: "internal", authority: "none" }],
      outputs: nodeKind === "boundary_sink" ? [] : [{ name: "out", dataType: "structured", mode: "barrier", taint: "internal", authority: "none" }],
    });
    state.selectedId = cleanId;
    rebuildAndRender();
    return true;
  }

  /** @param {string} id */
  function deleteUnit(id) {
    const before = state.raw.nodes.length;
    if (before <= 1) return false;
    state.raw.nodes = state.raw.nodes.filter((n) => n.id !== id);
    state.raw.edges = state.raw.edges.filter((e) => e.fromNode !== id && e.toNode !== id);
    state.raw.boundaries = state.raw.boundaries.filter((b) => b.sourceNode !== id);
    rebuildAndRender();
    return state.raw.nodes.length < before;
  }

  /** @param {string} nodeId @param {string} dir @param {string} name @param {string} dataType @param {string} mode @param {string} taint @param {string} authority */
  function addPin(nodeId, dir, name, dataType, mode, taint, authority) {
    const node = state.raw.nodes.find((n) => n.id === nodeId);
    const cleanName = String(name || "").trim().replace(/[^a-zA-Z0-9_-]/g, "_");
    if (!node || !cleanName) return false;
    const pin = {
      name: cleanName,
      dataType: VALID_DATA_TYPES.has(dataType) ? dataType : "structured",
      mode: VALID_MODES.has(mode) ? mode : "barrier",
      taint: VALID_TAINTS.has(taint) ? taint : "internal",
      authority: VALID_AUTHORITIES.has(authority) ? authority : "none",
    };
    const list = dir === "out" ? node.outputs : node.inputs;
    if (list.some((p) => p.name === cleanName)) return false;
    list.push(pin);
    rebuildAndRender();
    return true;
  }

  /** @param {string} fromNode @param {string} fromPin @param {string} toNode @param {string} toPin @param {boolean} linear */
  function addWire(fromNode, fromPin, toNode, toPin, linear) {
    if (!fromNode || !fromPin || !toNode || !toPin) return false;
    const id = "e_" + String(state.raw.edges.length + 1) + "_" + fromNode + "_" + toNode;
    state.raw.edges.push({
      id,
      fromNode,
      fromPin,
      toNode,
      toPin,
      linear: Boolean(linear),
      rawHttp: false,
      leaseId: null,
      policyLabel: null,
    });
    rebuildAndRender();
    return true;
  }

  /** @param {string} nodeId @param {number} x @param {number} y */
  function moveUnit(nodeId, x, y) {
    const node = state.raw.nodes.find((n) => n.id === nodeId);
    if (!node) return false;
    node.x = Math.max(95, Math.min(W - 95, Math.round(x)));
    node.y = Math.max(120, Math.min(H - 95, Math.round(y)));
    rebuildAndRender();
    return true;
  }

  function exportCanonicalGap() {
    return emitCanonicalGap(state.raw);
  }

  /** @returns {DomDocumentLike | null} */
  function getDoc() {
    const scope = /** @type {{ document?: DomDocumentLike }} */ (/** @type {unknown} */ (globalThis));
    return typeof scope.document === "object" && scope.document !== null ? scope.document : null;
  }

  /** @param {DomDocumentLike} doc @param {string} tag @param {Record<string, string | number | undefined>} [attrs] @param {string} [text] @returns {DomNodeLike} */
  function el(doc, tag, attrs, text) {
    const node = doc.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        const val = attrs[k];
        if (val !== undefined) node.setAttribute(k, String(val));
      }
    }
    if (text !== undefined) node.textContent = text;
    return node;
  }

  /** @param {VisualModel} model @param {string} nodeId @param {string} pinId */
  function findPin(model, nodeId, pinId) {
    const node = model.nodes.find((n) => n.id === nodeId);
    if (!node) return null;
    const pin = node.pins.find((p) => p.id === pinId);
    if (!pin) return null;
    return { node, pin, ...pinGeom(node, pin) };
  }

  function updateSidebar() {
    const doc = getDoc();
    if (!doc) return;
    const node = state.model.nodes.find((n) => n.id === state.selectedId) ?? state.model.nodes[0];
    if (!node) return;
    /** @param {string} id @param {string} val */
    const set = (id, val) => {
      const target = doc.getElementById(id);
      if (target) target.textContent = val;
    };
    set("sel-topology", state.model.topologyId);
    set("sel-title", node.title);
    set("sel-role", node.role);
    set("sel-zone", node.zone);
    set("sel-usd", node.usd);
    set("sel-fuel", node.fuel);
    set("sel-pins", node.pinsSummary);
    set("ceiling-out", state.model.ceilingLabel);
    const verdictEl = doc.getElementById("sel-verdict");
    if (verdictEl) {
      verdictEl.textContent = state.model.verdict.label;
      verdictEl.className = state.model.verdict.allowed ? "bp-allow" : "bp-deny";
    }
  }

  function renderSvg() {
    const doc = getDoc();
    if (!doc) return;
    const svg = doc.getElementById("unit-svg");
    if (!svg) return;
    svg.setAttribute("viewBox", `0 0 ${String(W)} ${String(H)}`);
    while (svg.firstChild) svg.removeChild(svg.firstChild);

    svg.appendChild(el(doc, "rect", { x: 0, y: 0, width: W, height: H, fill: "#020208" }));
    const dotGroup = el(doc, "g");
    for (let x = 44; x < W - 20; x += 48) {
      for (let y = 48; y < H - 36; y += 48) {
        dotGroup.appendChild(el(doc, "circle", { cx: x, cy: y, r: 0.9, fill: "#4DC8E0", "fill-opacity": 0.16 }));
      }
    }
    svg.appendChild(dotGroup);

    const contourStroke = state.model.verdict.allowed ? "#4DC8E0" : "#FF3B4E";
    svg.appendChild(
      el(doc, "path", {
        d: state.model.contourPath,
        fill: "#0A0A14",
        "fill-opacity": 0.48,
        stroke: contourStroke,
        "stroke-opacity": 0.62,
        "stroke-width": 1.5,
        "stroke-dasharray": "8 6",
      }),
    );

    const cb = state.model.contourBounds;
    const capAttrs = {
      "text-anchor": "middle",
      "font-family": "DejaVu Sans Mono, monospace",
      "font-size": 11,
      "font-weight": 700,
      "letter-spacing": 1.8,
      fill: contourStroke,
    };
    svg.appendChild(el(doc, "text", { ...capAttrs, x: cb.cx, y: Math.max(96, cb.cy - cb.ry - 16) }, "AEP EXECUTION BOUNDARY"));
    svg.appendChild(el(doc, "text", { ...capAttrs, x: 235, y: 122 }, "HOST BOUNDARY GRANTS"));
    svg.appendChild(el(doc, "text", { ...capAttrs, x: 1255, y: 164 }, "MERKLE ADMIT SINK"));

    const plugGroup = el(doc, "g");
    for (const lk of state.model.links) {
      const a = findPin(state.model, lk.from[0], lk.from[1]);
      const b = findPin(state.model, lk.to[0], lk.to[1]);
      if (!a || !b) continue;
      /** @type {[number, number]} */
      const p0 = [a.px, a.py];
      /** @type {[number, number]} */
      const p3 = [b.px, b.py];
      const stroke = !state.model.verdict.allowed ? "#FF3B4E" : lk.kind === "stream" ? "#FFFFFF" : "#70E8FF";
      const d = `M ${p0[0].toFixed(1)},${p0[1].toFixed(1)} C ${String(lk.c1[0])},${String(lk.c1[1])} ${String(lk.c2[0])},${String(lk.c2[1])} ${p3[0].toFixed(1)},${p3[1].toFixed(1)}`;
      if (lk.kind !== "stream") {
        svg.appendChild(el(doc, "path", { d, fill: "none", stroke, "stroke-opacity": 0.18, "stroke-width": 7.5, "stroke-linecap": "round" }));
      }
      /** @type {Record<string, string | number>} */
      const pAttrs = { d, fill: "none", stroke, "stroke-width": lk.kind === "cap" ? 2.4 : lk.kind === "barrier" ? 2.2 : 1.8, "stroke-linecap": "round" };
      if (lk.kind === "stream") pAttrs["stroke-dasharray"] = "6 5";
      svg.appendChild(el(doc, "path", pAttrs));

      for (const t of lk.pulses) {
        const pt = cubicPoint(p0, lk.c1, lk.c2, p3, t);
        svg.appendChild(el(doc, "circle", { cx: pt[0].toFixed(1), cy: pt[1].toFixed(1), r: 3.4, fill: stroke }));
      }
      if (typeof lk.contourPlugT === "number") {
        const bp = cubicPoint(p0, lk.c1, lk.c2, p3, lk.contourPlugT);
        plugGroup.appendChild(el(doc, "circle", { cx: bp[0].toFixed(1), cy: bp[1].toFixed(1), r: 9, fill: "#020208", stroke: contourStroke, "stroke-width": 1.6 }));
        plugGroup.appendChild(el(doc, "circle", { cx: bp[0].toFixed(1), cy: bp[1].toFixed(1), r: 3.2, fill: stroke }));
      }
      svg.appendChild(
        el(doc, "text", { x: lk.labelPos[0], y: lk.labelPos[1], "text-anchor": "middle", "font-family": "DejaVu Sans Mono, monospace", "font-size": 11, "font-weight": 700, "letter-spacing": 1.4, fill: stroke }, lk.label),
      );
    }
    svg.appendChild(plugGroup);

    for (const n of state.model.nodes) {
      const g = el(doc, "g", { class: "unit-node", "data-id": n.id });
      const selected = n.id === state.selectedId;
      if (n.focal || selected) {
        g.appendChild(el(doc, "circle", { cx: n.cx, cy: n.cy, r: n.r + 12, fill: "none", stroke: state.model.verdict.allowed ? "#70E8FF" : "#FF3B4E", "stroke-opacity": selected ? 0.45 : 0.24, "stroke-width": 1.3, "stroke-dasharray": "3 5" }));
      }
      for (const p of n.pins) {
        const pg = pinGeom(n, p);
        const pinStroke = p.kind === "stream" ? "#FFFFFF" : "#70E8FF";
        g.appendChild(el(doc, "line", { x1: pg.rx.toFixed(1), y1: pg.ry.toFixed(1), x2: pg.px.toFixed(1), y2: pg.py.toFixed(1), stroke: pinStroke, "stroke-width": 1.9 }));
        g.appendChild(el(doc, "circle", { cx: pg.px.toFixed(1), cy: pg.py.toFixed(1), r: PIN_R, fill: p.dir === "out" ? pinStroke : "#020208", stroke: pinStroke, "stroke-width": 2 }));
      }
      g.appendChild(el(doc, "circle", { cx: n.cx, cy: n.cy, r: n.r, fill: "#0A0A14", stroke: selected ? "#70E8FF" : n.accent, "stroke-width": n.focal || selected ? 2.8 : 2.1 }));
      g.appendChild(el(doc, "circle", { cx: n.cx, cy: n.cy, r: n.r - 8, fill: "none", stroke: n.accent, "stroke-opacity": n.doubleRing ? 0.5 : 0.22, "stroke-width": 1.1 }));
      g.appendChild(el(doc, "text", { x: n.cx, y: n.focal ? n.cy - 25 : n.cy - 19, "text-anchor": "middle", "font-family": "DejaVu Sans Mono, monospace", "font-size": 9.5, "font-weight": 700, fill: "#4DC8E0" }, n.role));
      g.appendChild(el(doc, "text", { x: n.cx, y: n.focal ? n.cy + 1 : n.cy + 3, "text-anchor": "middle", "font-family": "DejaVu Sans, sans-serif", "font-size": n.focal ? 14.5 : 12.5, "font-weight": 700, fill: "#FFFFFF" }, n.title));
      g.appendChild(el(doc, "text", { x: n.cx, y: n.cy + 23, "text-anchor": "middle", "font-family": "DejaVu Sans Mono, monospace", "font-size": n.focal ? 14 : 12.5, "font-weight": 700, fill: "#70E8FF" }, n.metric));
      if (n.subMetric) {
        g.appendChild(el(doc, "text", { x: n.cx, y: n.cy + 40, "text-anchor": "middle", "font-family": "DejaVu Sans Mono, monospace", "font-size": 10, "font-weight": 700, fill: "#4DC8E0" }, n.subMetric));
      }
      g.addEventListener("mousedown", () => {
        state.selectedId = n.id;
        state.draggingId = n.id;
        updateSidebar();
        renderActive();
      });
      g.addEventListener("click", () => {
        state.selectedId = n.id;
        updateSidebar();
        renderActive();
      });
      svg.appendChild(g);
    }
  }

  function renderCanvas() {
    const doc = getDoc();
    if (!doc) return;
    const rawCanvas = doc.getElementById("unit-canvas");
    if (!rawCanvas || typeof rawCanvas.getContext !== "function") return;
    const ctx = rawCanvas.getContext("2d");
    if (!ctx) return;
    ctx.fillStyle = "#020208";
    ctx.fillRect(0, 0, W, H);

    ctx.fillStyle = "rgba(77, 200, 224, 0.16)";
    for (let x = 44; x < W - 20; x += 48) {
      for (let y = 48; y < H - 36; y += 48) {
        ctx.beginPath();
        ctx.arc(x, y, 0.9, 0, Math.PI * 2);
        ctx.fill();
      }
    }

    const cb = state.model.contourBounds;
    const contourCol = state.model.verdict.allowed ? "#4DC8E0" : "#FF3B4E";
    ctx.save();
    ctx.strokeStyle = contourCol;
    ctx.lineWidth = 1.5;
    ctx.setLineDash([8, 6]);
    ctx.beginPath();
    ctx.ellipse(cb.cx, cb.cy, cb.rx, cb.ry, 0, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();

    ctx.textAlign = "center";
    ctx.fillStyle = contourCol;
    ctx.font = "700 11px monospace";
    ctx.fillText("AEP EXECUTION BOUNDARY", cb.cx, Math.max(96, cb.cy - cb.ry - 16));
    ctx.fillText("HOST BOUNDARY GRANTS", 235, 122);
    ctx.fillText("MERKLE ADMIT SINK", 1255, 164);

    for (const lk of state.model.links) {
      const a = findPin(state.model, lk.from[0], lk.from[1]);
      const b = findPin(state.model, lk.to[0], lk.to[1]);
      if (!a || !b) continue;
      const stroke = !state.model.verdict.allowed ? "#FF3B4E" : lk.kind === "stream" ? "#FFFFFF" : "#70E8FF";
      ctx.save();
      ctx.strokeStyle = stroke;
      ctx.lineWidth = lk.kind === "cap" ? 2.4 : 2;
      if (lk.kind === "stream") ctx.setLineDash([6, 5]);
      ctx.beginPath();
      ctx.moveTo(a.px, a.py);
      ctx.bezierCurveTo(lk.c1[0], lk.c1[1], lk.c2[0], lk.c2[1], b.px, b.py);
      ctx.stroke();
      ctx.restore();

      /** @type {[number, number]} */
      const p0 = [a.px, a.py];
      /** @type {[number, number]} */
      const p3 = [b.px, b.py];
      for (const t of lk.pulses) {
        const pt = cubicPoint(p0, lk.c1, lk.c2, p3, t);
        ctx.fillStyle = stroke;
        ctx.beginPath();
        ctx.arc(pt[0], pt[1], 3.4, 0, Math.PI * 2);
        ctx.fill();
      }
      if (typeof lk.contourPlugT === "number") {
        const bp = cubicPoint(p0, lk.c1, lk.c2, p3, lk.contourPlugT);
        ctx.fillStyle = "#020208";
        ctx.strokeStyle = contourCol;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(bp[0], bp[1], 9, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
        ctx.fillStyle = stroke;
        ctx.beginPath();
        ctx.arc(bp[0], bp[1], 3.2, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.fillStyle = stroke;
      ctx.font = "700 11px monospace";
      ctx.fillText(lk.label, lk.labelPos[0], lk.labelPos[1]);
    }

    for (const n of state.model.nodes) {
      for (const p of n.pins) {
        const pg = pinGeom(n, p);
        const col = p.kind === "stream" ? "#FFFFFF" : "#70E8FF";
        ctx.strokeStyle = col;
        ctx.lineWidth = 1.9;
        ctx.beginPath();
        ctx.moveTo(pg.rx, pg.ry);
        ctx.lineTo(pg.px, pg.py);
        ctx.stroke();
        ctx.fillStyle = p.dir === "out" ? col : "#020208";
        ctx.beginPath();
        ctx.arc(pg.px, pg.py, PIN_R, 0, Math.PI * 2);
        ctx.fill();
        ctx.stroke();
      }
      ctx.fillStyle = "#0A0A14";
      ctx.strokeStyle = n.id === state.selectedId ? "#70E8FF" : n.accent;
      ctx.lineWidth = n.focal ? 2.8 : 2.1;
      ctx.beginPath();
      ctx.arc(n.cx, n.cy, n.r, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();
      ctx.textAlign = "center";
      ctx.fillStyle = "#4DC8E0";
      ctx.font = "700 10px monospace";
      ctx.fillText(n.role, n.cx, n.cy - 20);
      ctx.fillStyle = "#FFFFFF";
      ctx.font = "700 13px sans-serif";
      ctx.fillText(n.title, n.cx, n.cy + 3);
      ctx.fillStyle = "#70E8FF";
      ctx.font = "700 13px monospace";
      ctx.fillText(n.metric, n.cx, n.cy + 23);
    }
  }

  function renderActive() {
    const doc = getDoc();
    if (!doc) return;
    const svg = doc.getElementById("unit-svg");
    const canvas = doc.getElementById("unit-canvas");
    if (!svg || !canvas) return;
    if (state.mode === "svg") {
      svg.removeAttribute("hidden");
      canvas.setAttribute("hidden", "");
      renderSvg();
    } else {
      svg.setAttribute("hidden", "");
      canvas.removeAttribute("hidden");
      renderCanvas();
    }
  }

  /** @param {string} text */
  function loadDocumentText(text) {
    try {
      state.raw = parseRawTopologyDocument(text);
      state.model = buildVisualModelFromRaw(state.raw);
      state.selectedId = state.model.nodes[0]?.id ?? "";
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      state.model = {
        ...DEFAULT_MODEL,
        verdict: { allowed: false, label: "DENY: " + msg.toUpperCase().slice(0, 48), reasons: [msg] },
      };
    }
    updateSidebar();
    renderActive();
  }

  function init() {
    const doc = getDoc();
    if (!doc) return;
    const btnSvg = doc.getElementById("btn-svg");
    const btnCanvas = doc.getElementById("btn-canvas");
    const fileInput = doc.getElementById("gap-file");
    const exampleSel = doc.getElementById("example-select");
    const btnExport = doc.getElementById("btn-export");
    const btnAddUnit = doc.getElementById("btn-add-unit");
    const btnDelUnit = doc.getElementById("btn-del-unit");
    const btnAddPin = doc.getElementById("btn-add-pin");
    const btnAddWire = doc.getElementById("btn-add-wire");
    const svg = doc.getElementById("unit-svg");
    const canvas = doc.getElementById("unit-canvas");

    if (btnSvg) {
      btnSvg.addEventListener("click", () => {
        state.mode = "svg";
        btnSvg.classList.add("bp-btn-active");
        if (btnCanvas) btnCanvas.classList.remove("bp-btn-active");
        renderActive();
      });
    }
    if (btnCanvas) {
      btnCanvas.addEventListener("click", () => {
        state.mode = "canvas";
        btnCanvas.classList.add("bp-btn-active");
        if (btnSvg) btnSvg.classList.remove("bp-btn-active");
        renderActive();
      });
    }
    if (exampleSel) {
      exampleSel.addEventListener("change", () => {
        const key = String(exampleSel.value || "audit");
        /** @type {Record<string, string>} */
        const map = EXAMPLES;
        loadDocumentText(map[key] || EXAMPLES.audit);
      });
    }
    if (btnExport) {
      btnExport.addEventListener("click", () => {
        const text = exportCanonicalGap();
        const scope = /** @type {{ Blob?: new (parts: string[], opts: { type: string }) => unknown, URL?: { createObjectURL?: (b: unknown) => string, revokeObjectURL?: (u: string) => void } }} */ (/** @type {unknown} */ (globalThis));
        if (typeof scope.Blob === "function" && scope.URL && typeof scope.URL.createObjectURL === "function") {
          const blob = new scope.Blob([text], { type: "text/plain;charset=utf-8" });
          const url = scope.URL.createObjectURL(blob);
          const a = doc.createElement("a");
          a.setAttribute("href", url);
          a.setAttribute("download", (state.raw.topologyId || "topology") + ".gap");
          if (typeof a.click === "function") a.click();
          if (typeof scope.URL.revokeObjectURL === "function") scope.URL.revokeObjectURL(url);
        }
      });
    }
    if (btnAddUnit) {
      btnAddUnit.addEventListener("click", () => {
        const idEl = doc.getElementById("new-unit-id");
        const kindEl = doc.getElementById("new-unit-kind");
        addUnit(idEl?.value || "unit_" + String(state.raw.nodes.length + 1), kindEl?.value || "leaf_nodelet");
        if (idEl) idEl.value = "";
      });
    }
    if (btnDelUnit) {
      btnDelUnit.addEventListener("click", () => {
        if (state.selectedId) deleteUnit(state.selectedId);
      });
    }
    if (btnAddPin) {
      btnAddPin.addEventListener("click", () => {
        const nameEl = doc.getElementById("pin-name");
        const dirEl = doc.getElementById("pin-dir");
        const typeEl = doc.getElementById("pin-type");
        const modeEl = doc.getElementById("pin-mode");
        if (state.selectedId && nameEl?.value) {
          addPin(state.selectedId, dirEl?.value || "in", nameEl.value, typeEl?.value || "structured", modeEl?.value || "barrier", "internal", "none");
          nameEl.value = "";
        }
      });
    }
    if (btnAddWire) {
      btnAddWire.addEventListener("click", () => {
        const fEl = doc.getElementById("wire-from");
        const tEl = doc.getElementById("wire-to");
        const lEl = doc.getElementById("wire-linear");
        const [fn, fp] = String(fEl?.value || "").split(".");
        const [tn, tp] = String(tEl?.value || "").split(".");
        if (fn && fp && tn && tp) {
          addWire(fn.trim(), fp.trim(), tn.trim(), tp.trim(), Boolean(lEl?.checked));
          if (fEl) fEl.value = "";
          if (tEl) tEl.value = "";
        }
      });
    }
    if (svg) {
      svg.addEventListener("mousemove", (ev) => {
        if (!state.draggingId || typeof svg.getBoundingClientRect !== "function") return;
        const rect = svg.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        const x = ((ev.clientX - rect.left) / rect.width) * W;
        const y = ((ev.clientY - rect.top) / rect.height) * H;
        moveUnit(state.draggingId, x, y);
      });
      svg.addEventListener("mouseup", () => { state.draggingId = null; });
    }
    if (canvas) {
      canvas.addEventListener("click", (ev) => {
        if (typeof canvas.getBoundingClientRect !== "function") return;
        const rect = canvas.getBoundingClientRect();
        if (rect.width <= 0 || rect.height <= 0) return;
        const x = ((ev.clientX - rect.left) / rect.width) * W;
        const y = ((ev.clientY - rect.top) / rect.height) * H;
        const hit = state.model.nodes.find((n) => Math.hypot(n.cx - x, n.cy - y) <= n.r);
        if (hit) {
          state.selectedId = hit.id;
          updateSidebar();
          renderActive();
        }
      });
    }
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        const f = fileInput.files?.[0];
        if (!f) return;
        const scope = /** @type {{ FileReader?: new () => { onload: (() => void) | null, result: unknown, readAsText: (file: unknown) => void } }} */ (/** @type {unknown} */ (globalThis));
        if (typeof scope.FileReader !== "function") return;
        const reader = new scope.FileReader();
        reader.onload = () => loadDocumentText(typeof reader.result === "string" ? reader.result : "");
        reader.readAsText(f);
      });
    }
    updateSidebar();
    renderActive();
  }

  /** @type {{ AepVisualGapInspector?: StudioApi }} */ (/** @type {unknown} */ (globalThis)).AepVisualGapInspector = {
    parseVisualGapDocument,
    loadDocumentText,
    exportCanonicalGap,
    addUnit,
    deleteUnit,
    addPin,
    addWire,
    moveUnit,
    EXAMPLES,
    DEFAULT_MODEL,
  };

  const doc = getDoc();
  if (doc) {
    if (doc.readyState === "loading") doc.addEventListener("DOMContentLoaded", init);
    else init();
  }
})();
