// @ts-check
"use strict";

/* Read-only zero-eval 2D SVG and Canvas2D Visual GAP MIMO-FSM Inspector for AEP 2.9.
   Dynamically parses Visual GAP (.gap, schema gap.aep.vgraph.v1) topology files and
   aep-workspace graph-export projections (aep.workspace.vgraph-projection.v1), computes
   circular Unit MIMO-FSM layouts with radial perimeter pin sockets, smooth Bezier wires,
   an enclosing AEP Execution Boundary with geometric boundary plugs and local static checks. */

/**
 * @typedef {"cap" | "stream" | "barrier"} WireKind
 * @typedef {{ id: string, dir: "in" | "out", deg: number, kind: WireKind }} PinView
 * @typedef {{
 *   id: string,
 *   title: string,
 *   role: string,
 *   zone: string,
 *   metric: string,
 *   subMetric?: string | undefined,
 *   usd: string,
 *   fuel: string,
 *   pinsSummary: string,
 *   cx: number,
 *   cy: number,
 *   r: number,
 *   accent: string,
 *   doubleRing: boolean,
 *   focal: boolean,
 *   pins: PinView[]
 * }} NodeView
 * @typedef {{
 *   from: [string, string],
 *   to: [string, string],
 *   kind: WireKind,
 *   label: string,
 *   c1: [number, number],
 *   c2: [number, number],
 *   labelPos: [number, number],
 *   pulses: number[],
 *   contourPlugT?: number | undefined
 * }} LinkView
 * @typedef {{
 *   fillStyle: string,
 *   strokeStyle: string,
 *   lineWidth: number,
 *   textAlign: string,
 *   font: string,
 *   fillRect: (x: number, y: number, w: number, h: number) => void,
 *   beginPath: () => void,
 *   arc: (x: number, y: number, r: number, s: number, e: number) => void,
 *   fill: () => void,
 *   stroke: () => void,
 *   save: () => void,
 *   restore: () => void,
 *   setLineDash: (segments: number[]) => void,
 *   ellipse: (x: number, y: number, rx: number, ry: number, rot: number, s: number, e: number) => void,
 *   moveTo: (x: number, y: number) => void,
 *   lineTo: (x: number, y: number) => void,
 *   bezierCurveTo: (cp1x: number, cp1y: number, cp2x: number, cp2y: number, x: number, y: number) => void,
 *   fillText: (text: string, x: number, y: number) => void
 * }} DomCanvasCtx
 * @typedef {{
 *   textContent: string | null,
 *   className: string,
 *   firstChild: DomNode | null,
 *   classList: { add: (name: string) => void, remove: (name: string) => void },
 *   files?: ArrayLike<unknown> | null,
 *   setAttribute: (name: string, value: string) => void,
 *   removeAttribute: (name: string) => void,
 *   appendChild: (child: DomNode) => DomNode,
 *   removeChild: (child: DomNode) => DomNode,
 *   addEventListener: (type: string, listener: () => void) => void,
 *   getContext?: (contextId: "2d") => DomCanvasCtx | null
 * }} DomNode
 * @typedef {{
 *   readyState: string,
 *   getElementById: (id: string) => DomNode | null,
 *   createElementNS: (ns: string, tag: string) => DomNode,
 *   addEventListener: (type: string, listener: () => void) => void
 * }} DomDocument
 * @typedef {{
 *   result: string | ArrayBuffer | null,
 *   onload: (() => void) | null,
 *   readAsText: (file: unknown) => void
 * }} DomFileReader
 * @typedef {new () => DomFileReader} DomFileReaderCtor
 * @typedef {{
 *   topologyId: string,
 *   ceilingLabel: string,
 *   verdict: { allowed: boolean, label: string, reasons: string[] },
 *   contourBounds: { cx: number, cy: number, rx: number, ry: number },
 *   contourPath: string,
 *   nodes: NodeView[],
 *   links: LinkView[]
 * }} VisualModel
 * @typedef {{
 *   name: string,
 *   dataType?: string,
 *   mode?: string,
 *   taint?: string,
 *   authority?: string
 * }} RawPin
 * @typedef {{
 *   id: string,
 *   title: string,
 *   kind: string,
 *   spendMicro: number,
 *   fuelLimit: number,
 *   inputs: RawPin[],
 *   outputs: RawPin[],
 *   requiredAuthorities: string[]
 * }} RawNode
 * @typedef {{
 *   id: string,
 *   fromNode: string,
 *   fromPin: string,
 *   toNode: string,
 *   toPin: string,
 *   kind?: WireKind,
 *   linear: boolean,
 *   rawHttp: boolean
 * }} RawEdge
 * @typedef {{
 *   sourceNode: string,
 *   authority?: string,
 *   maxSpendMicro: number
 * }} RawBoundary
 * @typedef {{
 *   parseVisualGapDocument: (text: string) => VisualModel,
 *   loadDocumentText: (text: string) => void,
 *   DEFAULT_MODEL: VisualModel
 * }} InspectorApi
 */

(function initInspector() {
  const SVG_NS = "http://www.w3.org/2000/svg";
  const W = 1460;
  const H = 640;
  const SPOKE = 26;
  const PIN_R = 6.5;

  /** @type {VisualModel} */
  const DEFAULT_MODEL = {
    topologyId: "aep-2.9-visual-gap",
    ceilingLabel: "CEILING $2.50 USD",
    verdict: { allowed: true, label: "ACYCLIC ALLOW", reasons: [] },
    contourBounds: { cx: 747, cy: 365, rx: 355, ry: 203 },
    contourPath:
      "M 392,360 C 392,202 520,162 735,162 C 950,162 1102,188 1102,310 C 1102,455 965,568 725,568 C 485,568 392,518 392,360 Z",
    nodes: [
      {
        id: "cap-net",
        title: "NET GRANT",
        role: "GRANT",
        zone: "HOST BOUNDARY",
        metric: "$1.50",
        usd: "$1.50 USD",
        fuel: "HOST GRANT",
        pinsSummary: "-> net_cap",
        cx: 235,
        cy: 205,
        r: 58,
        accent: "#4DC8E0",
        doubleRing: false,
        focal: false,
        pins: [{ id: "net_cap", dir: "out", deg: 8, kind: "cap" }],
      },
      {
        id: "cap-spend",
        title: "SPEND CAP",
        role: "GRANT",
        zone: "HOST BOUNDARY",
        metric: "$1.00",
        usd: "$1.00 USD",
        fuel: "HOST GRANT",
        pinsSummary: "-> spend_cap",
        cx: 235,
        cy: 365,
        r: 58,
        accent: "#4DC8E0",
        doubleRing: false,
        focal: false,
        pins: [{ id: "spend_cap", dir: "out", deg: -5, kind: "cap" }],
      },
      {
        id: "ingest",
        title: "INGEST",
        role: "NODELET",
        zone: "CAW SANDBOX",
        metric: "$0.40",
        usd: "$0.40 USD",
        fuel: "450K FUEL",
        pinsSummary: "-> raw_doc",
        cx: 505,
        cy: 470,
        r: 56,
        accent: "#FFFFFF",
        doubleRing: false,
        focal: false,
        pins: [{ id: "raw_doc", dir: "out", deg: 0, kind: "stream" }],
      },
      {
        id: "declass",
        title: "DECLASS",
        role: "GATE",
        zone: "CAW SANDBOX",
        metric: "$0.20",
        usd: "$0.20 USD",
        fuel: "220K FUEL",
        pinsSummary: "raw -> clean_out",
        cx: 745,
        cy: 470,
        r: 58,
        accent: "#70E8FF",
        doubleRing: true,
        focal: false,
        pins: [
          { id: "raw", dir: "in", deg: 180, kind: "stream" },
          { id: "clean_out", dir: "out", deg: -36, kind: "barrier" },
        ],
      },
      {
        id: "dispatch",
        title: "DISPATCH",
        role: "MIMO UNIT",
        zone: "CAW SANDBOX",
        metric: "$1.50",
        subMetric: "720K FUEL",
        usd: "$1.50 USD",
        fuel: "720K FUEL",
        pinsSummary: "net_cap, spend_cap, clean_out -> receipt",
        cx: 965,
        cy: 300,
        r: 74,
        accent: "#70E8FF",
        doubleRing: true,
        focal: true,
        pins: [
          { id: "net_cap", dir: "in", deg: -146, kind: "cap" },
          { id: "spend_cap", dir: "in", deg: 174, kind: "cap" },
          { id: "clean_out", dir: "in", deg: 132, kind: "barrier" },
          { id: "receipt", dir: "out", deg: 0, kind: "cap" },
        ],
      },
      {
        id: "admit-sink",
        title: "ADMIT SINK",
        role: "LEDGER",
        zone: "MERKLE SINK",
        metric: "$0.10",
        usd: "$0.10 USD",
        fuel: "140K FUEL",
        pinsSummary: "receipt ->",
        cx: 1255,
        cy: 300,
        r: 60,
        accent: "#4DC8E0",
        doubleRing: true,
        focal: false,
        pins: [{ id: "receipt", dir: "in", deg: 180, kind: "cap" }],
      },
    ],
    links: [
      {
        from: ["cap-net", "net_cap"],
        to: ["dispatch", "net_cap"],
        kind: "cap",
        label: "NET_CAP",
        c1: [530, 210],
        c2: [695, 222],
        labelPos: [625, 206],
        pulses: [0.62],
        contourPlugT: 0.232,
      },
      {
        from: ["cap-spend", "spend_cap"],
        to: ["dispatch", "spend_cap"],
        kind: "cap",
        label: "SPEND_CAP",
        c1: [495, 355],
        c2: [685, 315],
        labelPos: [620, 315],
        pulses: [0.64],
        contourPlugT: 0.145,
      },
      {
        from: ["ingest", "raw_doc"],
        to: ["declass", "raw"],
        kind: "stream",
        label: "RAW_DOC",
        c1: [615, 470],
        c2: [635, 470],
        labelPos: [625, 450],
        pulses: [0.5],
      },
      {
        from: ["declass", "clean_out"],
        to: ["dispatch", "clean_out"],
        kind: "barrier",
        label: "CLEAN_OUT",
        c1: [835, 408],
        c2: [865, 392],
        labelPos: [894, 422],
        pulses: [0.52],
      },
      {
        from: ["dispatch", "receipt"],
        to: ["admit-sink", "receipt"],
        kind: "cap",
        label: "RECEIPT",
        c1: [1100, 300],
        c2: [1135, 300],
        labelPos: [1142, 272],
        pulses: [0.76],
        contourPlugT: 0.365,
      },
    ],
  };

  /** @type {{ model: VisualModel, selectedId: string, mode: "svg" | "canvas" }} */
  const state = {
    model: DEFAULT_MODEL,
    selectedId: "dispatch",
    mode: "svg",
  };

  /**
   * @param {string} raw
   * @returns {Record<string, string>}
   */
  function parseKvSegments(raw) {
    /** @type {Record<string, string>} */
    const out = {};
    for (const seg of raw.split("|")) {
      const part = seg.trim();
      if (!part) continue;
      const eq = part.indexOf("=");
      if (eq < 1) continue;
      out[part.slice(0, eq).trim()] = part.slice(eq + 1).trim();
    }
    return out;
  }

  /**
   * @param {number} micro
   * @returns {string}
   */
  function formatUsd(micro) {
    const n = Number(micro || 0);
    if (!Number.isFinite(n) || n <= 0) return "$0.00";
    return "$" + (n / 1000000).toFixed(2);
  }

  /**
   * @param {number} fuel
   * @returns {string}
   */
  function formatFuel(fuel) {
    const n = Number(fuel || 0);
    if (!Number.isFinite(n) || n <= 0) return "HOST GRANT";
    if (n >= 1000) return String(Math.round(n / 1000)) + "K FUEL";
    return String(n) + " FUEL";
  }

  /**
   * @param {number} count
   * @param {number} centerDeg
   * @param {number} spanDeg
   * @returns {number[]}
   */
  function distributeArcDegrees(count, centerDeg, spanDeg) {
    if (count <= 0) return [];
    if (count === 1) return [centerDeg];
    const step = spanDeg / (count - 1);
    const start = centerDeg - spanDeg / 2;
    /** @type {number[]} */
    const result = [];
    for (let i = 0; i < count; i += 1) {
      result.push(Math.round(start + i * step));
    }
    return result;
  }

  /**
   * @param {string} kind
   * @returns {string}
   */
  function classifyNodeZone(kind) {
    if (kind === "boundary_source") return "HOST BOUNDARY";
    if (kind === "boundary_sink") return "MERKLE SINK";
    return "CAW SANDBOX";
  }

  /**
   * @param {string} kind
   * @param {number} inCount
   * @param {number} outCount
   * @returns {string}
   */
  function classifyNodeRole(kind, inCount, outCount) {
    if (kind === "boundary_source") return "GRANT";
    if (kind === "boundary_sink") return "LEDGER";
    if (kind === "declassifier") return "GATE";
    if (inCount >= 2 && outCount >= 1) return "MIMO UNIT";
    return "NODELET";
  }

  /**
   * @param {RawNode[]} rawNodes
   * @param {RawEdge[]} rawEdges
   * @param {RawBoundary[]} boundaries
   * @returns {string[]}
   */
  function detectStaticDenials(rawNodes, rawEdges, boundaries) {
    /** @type {string[]} */
    const reasons = [];
    /** @type {Map<string, RawNode>} */
    const nodeById = new Map();
    for (const n of rawNodes) {
      nodeById.set(n.id, n);
    }

    /** @type {Map<string, { count: number, linear: boolean }>} */
    const outCounts = new Map();
    /** @type {Map<string, string[]>} */
    const adj = new Map();
    for (const n of rawNodes) {
      adj.set(n.id, []);
    }

    for (const e of rawEdges) {
      if (e.rawHttp) {
        reasons.push("RAW HTTP BYPASS ON " + e.id);
      }
      if (!nodeById.has(e.fromNode) || !nodeById.has(e.toNode)) {
        reasons.push("UNKNOWN ENDPOINT ON " + e.id);
        continue;
      }
      const list = adj.get(e.fromNode);
      if (list) list.push(e.toNode);
      const key = e.fromNode + "." + e.fromPin;
      const cur = outCounts.get(key) ?? { count: 0, linear: false };
      cur.count += 1;
      if (e.linear) cur.linear = true;
      outCounts.set(key, cur);
    }

    outCounts.forEach((info, key) => {
      if (info.linear && info.count > 1) {
        reasons.push("LINEAR FANOUT ON " + key);
      }
    });

    /** @type {Map<string, number>} */
    const color = new Map();
    /**
     * @param {string} u
     * @returns {boolean}
     */
    function hasCycle(u) {
      color.set(u, 1);
      const nbrs = adj.get(u) ?? [];
      for (const v of nbrs) {
        const st = color.get(v) ?? 0;
        if (st === 1) return true;
        if (st === 0 && hasCycle(v)) return true;
      }
      color.set(u, 2);
      return false;
    }

    for (const id of nodeById.keys()) {
      if ((color.get(id) ?? 0) === 0 && hasCycle(id)) {
        reasons.push("CYCLIC DEADLOCK DETECTED");
        break;
      }
    }

    const boundarySources = new Set(boundaries.map((b) => b.sourceNode));
    for (const n of rawNodes) {
      for (const auth of n.requiredAuthorities) {
        const wired = rawEdges.some(
          (e) => e.toNode === n.id && (boundarySources.has(e.fromNode) || e.kind === "cap"),
        );
        if (!wired) {
          reasons.push("UNWIRED AUTHORITY " + auth.toUpperCase() + " ON " + n.id);
        }
      }
    }

    return reasons;
  }

  /**
   * @param {NodeView} node
   * @param {PinView} pin
   * @returns {{ rx: number, ry: number, px: number, py: number }}
   */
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

  /**
   * @param {string} topologyId
   * @param {RawNode[]} rawNodes
   * @param {RawEdge[]} rawEdges
   * @param {RawBoundary[]} boundaries
   * @returns {VisualModel}
   */
  function buildDynamicVisualModel(topologyId, rawNodes, rawEdges, boundaries) {
    const boundaryNodes = rawNodes.filter((n) => n.kind === "boundary_source");
    const sinkNodes = rawNodes.filter((n) => n.kind === "boundary_sink");
    const innerNodes = rawNodes.filter(
      (n) => n.kind !== "boundary_source" && n.kind !== "boundary_sink",
    );

    /** @type {Array<RawNode & { cx: number, cy: number }>} */
    const positioned = [];

    /**
     * @param {RawNode[]} list
     * @param {number} cx
     * @param {number} topY
     * @param {number} bottomY
     */
    function placeColumn(list, cx, topY, bottomY) {
      const count = list.length;
      if (count === 0) return;
      const step = count === 1 ? 0 : (bottomY - topY) / (count - 1);
      list.forEach((item, idx) => {
        const cy =
          count === 1 ? Math.round((topY + bottomY) / 2) : Math.round(topY + idx * step);
        positioned.push({ ...item, cx, cy });
      });
    }

    placeColumn(boundaryNodes, 225, 200, 440);
    if (innerNodes.length <= 2) {
      placeColumn(innerNodes, 740, 230, 440);
    } else {
      const cols = Math.min(3, Math.ceil(Math.sqrt(innerNodes.length)));
      const perCol = Math.ceil(innerNodes.length / cols);
      for (let c = 0; c < cols; c += 1) {
        const slice = innerNodes.slice(c * perCol, (c + 1) * perCol);
        const cx = Math.round(495 + (c * 465) / Math.max(1, cols - 1));
        placeColumn(slice, cx, 230, 470);
      }
    }
    placeColumn(sinkNodes, 1255, 220, 440);

    let totalCeilingMicro = 0;
    for (const b of boundaries) {
      totalCeilingMicro += Number(b.maxSpendMicro || 0);
    }
    if (totalCeilingMicro === 0) {
      for (const n of positioned) {
        totalCeilingMicro += Number(n.spendMicro || 0);
      }
    }

    const denialReasons = detectStaticDenials(rawNodes, rawEdges, boundaries);
    const allowed = denialReasons.length === 0;

    /** @type {NodeView[]} */
    const nodes = positioned.map((n) => {
      const inList = n.inputs;
      const outList = n.outputs;
      const focal = inList.length >= 2 && n.kind === "leaf_nodelet";
      const r = focal ? 72 : 58;
      const inDegs = distributeArcDegrees(
        inList.length,
        180,
        Math.min(92, Math.max(36, inList.length * 32)),
      );
      const outDegs = distributeArcDegrees(
        outList.length,
        0,
        Math.min(84, Math.max(32, outList.length * 30)),
      );
      /** @type {PinView[]} */
      const pins = [];
      inList.forEach((p, i) => {
        pins.push({
          id: p.name,
          dir: "in",
          deg: inDegs[i] ?? 180,
          kind: p.dataType === "capability" ? "cap" : p.mode === "stream" ? "stream" : "barrier",
        });
      });
      outList.forEach((p, i) => {
        pins.push({
          id: p.name,
          dir: "out",
          deg: outDegs[i] ?? 0,
          kind: p.dataType === "capability" ? "cap" : p.mode === "stream" ? "stream" : "barrier",
        });
      });

      const inNames = inList.map((p) => p.name);
      const outNames = outList.map((p) => p.name);
      const summary =
        (inNames.length ? inNames.join(", ") + " " : "") +
        "->" +
        (outNames.length ? " " + outNames.join(", ") : "");

      const accent =
        !allowed && n.kind === "leaf_nodelet"
          ? "#FF3B4E"
          : n.kind === "declassifier" || focal
            ? "#70E8FF"
            : n.kind === "leaf_nodelet"
              ? "#FFFFFF"
              : "#4DC8E0";

      return {
        id: n.id,
        title: (n.title || n.id).toUpperCase().slice(0, 14),
        role: classifyNodeRole(n.kind, inList.length, outList.length),
        zone: classifyNodeZone(n.kind),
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

    /** @type {Map<string, NodeView>} */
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

    /** @type {LinkView[]} */
    const links = [];
    for (const e of rawEdges) {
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
      /** @type {number | undefined} */
      let contourPlugT = undefined;
      if (crosses) {
        let bestT = 0.5;
        let bestErr = 999;
        for (let step = 5; step <= 95; step += 1) {
          const t = step / 100;
          const pt = cubicPoint([a.px, a.py], c1, c2, [b.px, b.py], t);
          const norm = Math.pow((pt[0] - cCx) / cRx, 2) + Math.pow((pt[1] - cCy) / cRy, 2);
          const err = Math.abs(norm - 1);
          if (err < bestErr) {
            bestErr = err;
            bestT = t;
          }
        }
        contourPlugT = bestT;
      }
      links.push({
        from: [sn.id, sp.id],
        to: [tn.id, tp.id],
        kind: e.kind ?? tp.kind,
        label: e.fromPin.toUpperCase(),
        c1,
        c2,
        labelPos: [Math.round(mid[0]), Math.round(mid[1] - 16)],
        pulses: [0.5],
        contourPlugT,
      });
    }

    return {
      topologyId: topologyId || "visual-gap-topology",
      ceilingLabel: "CEILING " + formatUsd(totalCeilingMicro) + " USD",
      verdict: {
        allowed,
        label: allowed ? "ACYCLIC ALLOW" : "DENY: " + (denialReasons[0] ?? "INVALID"),
        reasons: denialReasons,
      },
      contourBounds: { cx: cCx, cy: cCy, rx: cRx, ry: cRy },
      contourPath,
      nodes,
      links,
    };
  }

  /**
   * @param {unknown} rawPin
   * @returns {RawPin}
   */
  function coerceRawPin(rawPin) {
    const obj = typeof rawPin === "object" && rawPin !== null ? /** @type {Record<string, unknown>} */ (rawPin) : {};
    return {
      name: typeof obj["name"] === "string" ? obj["name"] : "pin",
      dataType: typeof obj["dataType"] === "string" ? obj["dataType"] : "bytes",
      mode: typeof obj["mode"] === "string" ? obj["mode"] : "barrier",
    };
  }

  /**
   * @param {string} text
   * @returns {VisualModel}
   */
  function parseVisualGapDocument(text) {
    const trimmed = String(text || "").trim();
    if (!trimmed) {
      throw new Error("Empty topology document");
    }

    if (trimmed.startsWith("{")) {
      /** @type {unknown} */
      const parsedJson = JSON.parse(trimmed);
      if (typeof parsedJson !== "object" || parsedJson === null) {
        throw new Error("Unsupported JSON projection schema");
      }
      const proj = /** @type {Record<string, unknown>} */ (parsedJson);
      if (proj["schemaId"] !== "aep.workspace.vgraph-projection.v1" || !Array.isArray(proj["nodes"])) {
        throw new Error("Unsupported JSON projection schema");
      }
      /** @type {RawNode[]} */
      const rawNodes = proj["nodes"].map((item) => {
        const n = typeof item === "object" && item !== null ? /** @type {Record<string, unknown>} */ (item) : {};
        const id = typeof n["id"] === "string" ? n["id"] : "node";
        const title = typeof n["title"] === "string" ? n["title"] : id;
        const kind = typeof n["kind"] === "string" ? n["kind"] : "leaf_nodelet";
        const spendUsd = typeof n["spendCapUsd"] === "number" ? n["spendCapUsd"] : 0;
        const fuelUnits = typeof n["fuelUnits"] === "number" ? n["fuelUnits"] : 0;
        const inputs = Array.isArray(n["inputs"]) ? n["inputs"].map(coerceRawPin) : [];
        const outputs = Array.isArray(n["outputs"]) ? n["outputs"].map(coerceRawPin) : [];
        return {
          id,
          title,
          kind,
          spendMicro: Math.round(spendUsd * 1000000),
          fuelLimit: Math.round(fuelUnits * 1000),
          inputs,
          outputs,
          requiredAuthorities: [],
        };
      });
      const edgesVal = Array.isArray(proj["edges"]) ? proj["edges"] : [];
      /** @type {RawEdge[]} */
      const rawEdges = edgesVal.map((item) => {
        const e = typeof item === "object" && item !== null ? /** @type {Record<string, unknown>} */ (item) : {};
        const wireKind = e["wireKind"];
        /** @type {WireKind} */
        const kind = wireKind === "capability" ? "cap" : wireKind === "stream" ? "stream" : "barrier";
        return {
          id: typeof e["id"] === "string" ? e["id"] : "edge",
          fromNode: typeof e["fromNode"] === "string" ? e["fromNode"] : "",
          fromPin: typeof e["fromPin"] === "string" ? e["fromPin"] : "",
          toNode: typeof e["toNode"] === "string" ? e["toNode"] : "",
          toPin: typeof e["toPin"] === "string" ? e["toPin"] : "",
          kind,
          linear: false,
          rawHttp: false,
        };
      });
      /** @type {RawBoundary[]} */
      const boundaries = rawNodes
        .filter((n) => n.kind === "boundary_source")
        .map((n) => ({ sourceNode: n.id, maxSpendMicro: n.spendMicro }));
      const topoId =
        typeof proj["topologyId"] === "string" ? proj["topologyId"] : "workspace-projection";
      return buildDynamicVisualModel(topoId, rawNodes, rawEdges, boundaries);
    }

    let topologyId = "visual-gap-topology";
    /** @type {RawBoundary[]} */
    const boundaries = [];
    /** @type {RawNode[]} */
    const rawNodes = [];
    /** @type {Map<string, number>} */
    const nodeIndex = new Map();
    /** @type {RawEdge[]} */
    const rawEdges = [];

    for (const rawLine of trimmed.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith("#")) continue;
      const colon = line.indexOf(":");
      if (colon < 1) continue;
      const key = line.slice(0, colon).trim();
      const val = line.slice(colon + 1).trim();
      if (key === "topology_id") {
        topologyId = val;
      } else if (key === "boundary") {
        const kv = parseKvSegments(val);
        if (kv["source_node"]) {
          boundaries.push({
            sourceNode: kv["source_node"],
            authority: kv["authority"] ?? "none",
            maxSpendMicro: Number(kv["max_spend_micro_usd"] ?? 0),
          });
        }
      } else if (key === "node") {
        const kv = parseKvSegments(val);
        const id = kv["id"];
        if (!id) continue;
        const reqRaw = kv["required_authorities"] ?? "";
        const reqAuth = reqRaw
          ? reqRaw
              .split(",")
              .map((s) => s.trim())
              .filter(Boolean)
          : [];
        /** @type {RawNode} */
        const rec = {
          id,
          title: id,
          kind: kv["kind"] ?? "leaf_nodelet",
          spendMicro: Number(kv["spend_cap_micro_usd"] ?? 0),
          fuelLimit: Number(kv["fuel_limit"] ?? 0),
          inputs: [],
          outputs: [],
          requiredAuthorities: reqAuth,
        };
        nodeIndex.set(rec.id, rawNodes.length);
        rawNodes.push(rec);
      } else if (key === "pin_in" || key === "pin_out") {
        const kv = parseKvSegments(val);
        const nodeName = kv["node"] ?? "";
        const pos = nodeIndex.get(nodeName);
        const pinName = kv["name"];
        if (pos === undefined || !pinName) continue;
        const targetNode = rawNodes[pos];
        if (!targetNode) continue;
        /** @type {RawPin} */
        const pin = {
          name: pinName,
          dataType: kv["data_type"] ?? "bytes",
          mode: kv["mode"] ?? "barrier",
          taint: kv["taint"] ?? "public",
          authority: kv["authority"] ?? "none",
        };
        if (key === "pin_in") targetNode.inputs.push(pin);
        else targetNode.outputs.push(pin);
      } else if (key === "edge") {
        const kv = parseKvSegments(val);
        if (!kv["from_node"] || !kv["to_node"]) continue;
        rawEdges.push({
          id: kv["id"] ?? "edge",
          fromNode: kv["from_node"],
          fromPin: kv["from_pin"] ?? "",
          toNode: kv["to_node"],
          toPin: kv["to_pin"] ?? "",
          linear: kv["linear_capability"] === "true",
          rawHttp: kv["raw_http"] === "true",
        });
      }
    }

    if (rawNodes.length === 0) {
      throw new Error("Visual GAP file contains zero nodes");
    }

    for (const b of boundaries) {
      const pos = nodeIndex.get(b.sourceNode);
      if (pos !== undefined) {
        const targetNode = rawNodes[pos];
        if (targetNode && targetNode.spendMicro === 0 && b.maxSpendMicro > 0) {
          targetNode.spendMicro = b.maxSpendMicro;
        }
      }
    }

    return buildDynamicVisualModel(topologyId, rawNodes, rawEdges, boundaries);
  }

  /**
   * @returns {DomDocument | null}
   */
  function getDoc() {
    const scope = /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (globalThis));
    const maybeDoc = scope["document"];
    if (typeof maybeDoc === "object" && maybeDoc !== null) {
      return /** @type {DomDocument} */ (maybeDoc);
    }
    return null;
  }

  /**
   * @param {DomDocument} doc
   * @param {string} tag
   * @param {Record<string, string | number>} [attrs]
   * @param {string} [text]
   * @returns {DomNode}
   */
  function el(doc, tag, attrs, text) {
    const node = doc.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const k of Object.keys(attrs)) {
        const v = attrs[k];
        if (v !== undefined) {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (text !== undefined) {
      node.textContent = text;
    }
    return node;
  }

  /**
   * @param {VisualModel} model
   * @param {string} nodeId
   * @param {string} pinId
   * @returns {{ node: NodeView, pin: PinView, rx: number, ry: number, px: number, py: number } | null}
   */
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
    /**
     * @param {string} id
     * @param {string} val
     */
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
        dotGroup.appendChild(
          el(doc, "circle", { cx: x, cy: y, r: 0.9, fill: "#4DC8E0", "fill-opacity": 0.16 }),
        );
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
    /** @type {Record<string, string | number>} */
    const captionAttrs = {
      "text-anchor": "middle",
      "font-family": "DejaVu Sans Mono, monospace",
      "font-size": 11,
      "font-weight": 700,
      "letter-spacing": 1.8,
      fill: contourStroke,
    };
    svg.appendChild(
      el(
        doc,
        "text",
        { ...captionAttrs, x: cb.cx, y: Math.max(96, cb.cy - cb.ry - 16) },
        "AEP EXECUTION BOUNDARY",
      ),
    );
    svg.appendChild(el(doc, "text", { ...captionAttrs, x: 235, y: 122 }, "HOST BOUNDARY GRANTS"));
    svg.appendChild(el(doc, "text", { ...captionAttrs, x: 1255, y: 164 }, "MERKLE ADMIT SINK"));

    const plugGroup = el(doc, "g");
    for (const lk of state.model.links) {
      const a = findPin(state.model, lk.from[0], lk.from[1]);
      const b = findPin(state.model, lk.to[0], lk.to[1]);
      if (!a || !b) continue;
      /** @type {[number, number]} */
      const p0 = [a.px, a.py];
      /** @type {[number, number]} */
      const p3 = [b.px, b.py];
      const stroke = !state.model.verdict.allowed
        ? "#FF3B4E"
        : lk.kind === "stream"
          ? "#FFFFFF"
          : "#70E8FF";
      const d =
        `M ${p0[0].toFixed(1)},${p0[1].toFixed(1)}` +
        ` C ${String(lk.c1[0])},${String(lk.c1[1])} ${String(lk.c2[0])},${String(lk.c2[1])}` +
        ` ${p3[0].toFixed(1)},${p3[1].toFixed(1)}`;

      if (lk.kind !== "stream") {
        svg.appendChild(
          el(doc, "path", {
            d,
            fill: "none",
            stroke,
            "stroke-opacity": 0.18,
            "stroke-width": 7.5,
            "stroke-linecap": "round",
          }),
        );
      }

      /** @type {Record<string, string | number>} */
      const pathAttrs = {
        d,
        fill: "none",
        stroke,
        "stroke-width": lk.kind === "cap" ? 2.4 : lk.kind === "barrier" ? 2.2 : 1.8,
        "stroke-linecap": "round",
      };
      if (lk.kind === "stream") {
        pathAttrs["stroke-dasharray"] = "6 5";
      }
      svg.appendChild(el(doc, "path", pathAttrs));

      for (const t of lk.pulses) {
        const pt = cubicPoint(p0, lk.c1, lk.c2, p3, t);
        svg.appendChild(
          el(doc, "circle", { cx: pt[0].toFixed(1), cy: pt[1].toFixed(1), r: 3.4, fill: stroke }),
        );
        svg.appendChild(
          el(doc, "circle", {
            cx: pt[0].toFixed(1),
            cy: pt[1].toFixed(1),
            r: 7.2,
            fill: "none",
            stroke,
            "stroke-opacity": 0.35,
            "stroke-width": 1,
          }),
        );
      }

      if (typeof lk.contourPlugT === "number") {
        const bp = cubicPoint(p0, lk.c1, lk.c2, p3, lk.contourPlugT);
        plugGroup.appendChild(
          el(doc, "circle", {
            cx: bp[0].toFixed(1),
            cy: bp[1].toFixed(1),
            r: 9,
            fill: "#020208",
            stroke: contourStroke,
            "stroke-width": 1.6,
          }),
        );
        plugGroup.appendChild(
          el(doc, "circle", { cx: bp[0].toFixed(1), cy: bp[1].toFixed(1), r: 3.2, fill: stroke }),
        );
      }

      svg.appendChild(
        el(
          doc,
          "text",
          {
            x: lk.labelPos[0],
            y: lk.labelPos[1],
            "text-anchor": "middle",
            "font-family": "DejaVu Sans Mono, monospace",
            "font-size": 11,
            "font-weight": 700,
            "letter-spacing": 1.4,
            fill: stroke,
          },
          lk.label,
        ),
      );
    }
    svg.appendChild(plugGroup);

    for (const n of state.model.nodes) {
      const g = el(doc, "g", { class: "unit-node", "data-id": n.id });
      const selected = n.id === state.selectedId;
      if (n.focal || selected) {
        g.appendChild(
          el(doc, "circle", {
            cx: n.cx,
            cy: n.cy,
            r: n.r + 12,
            fill: "none",
            stroke: state.model.verdict.allowed ? "#70E8FF" : "#FF3B4E",
            "stroke-opacity": selected ? 0.45 : 0.24,
            "stroke-width": 1.3,
            "stroke-dasharray": "3 5",
          }),
        );
      }

      for (const p of n.pins) {
        const pg = pinGeom(n, p);
        const pinStroke = p.kind === "stream" ? "#FFFFFF" : "#70E8FF";
        const pinFill = p.dir === "out" ? pinStroke : "#020208";
        g.appendChild(
          el(doc, "line", {
            x1: pg.rx.toFixed(1),
            y1: pg.ry.toFixed(1),
            x2: pg.px.toFixed(1),
            y2: pg.py.toFixed(1),
            stroke: pinStroke,
            "stroke-width": 1.9,
          }),
        );
        g.appendChild(
          el(doc, "circle", {
            cx: pg.px.toFixed(1),
            cy: pg.py.toFixed(1),
            r: PIN_R,
            fill: pinFill,
            stroke: pinStroke,
            "stroke-width": 2,
          }),
        );
        if (p.dir === "in") {
          g.appendChild(
            el(doc, "circle", { cx: pg.px.toFixed(1), cy: pg.py.toFixed(1), r: 2.2, fill: pinStroke }),
          );
        }
      }

      g.appendChild(
        el(doc, "circle", {
          cx: n.cx,
          cy: n.cy,
          r: n.r,
          fill: "#0A0A14",
          stroke: selected ? "#70E8FF" : n.accent,
          "stroke-width": n.focal || selected ? 2.8 : 2.1,
        }),
      );
      g.appendChild(
        el(doc, "circle", {
          cx: n.cx,
          cy: n.cy,
          r: n.r - 8,
          fill: "none",
          stroke: n.accent,
          "stroke-opacity": n.doubleRing ? 0.5 : 0.22,
          "stroke-width": 1.1,
        }),
      );

      g.appendChild(
        el(
          doc,
          "text",
          {
            x: n.cx,
            y: n.focal ? n.cy - 25 : n.cy - 19,
            "text-anchor": "middle",
            "font-family": "DejaVu Sans Mono, monospace",
            "font-size": 9.5,
            "font-weight": 700,
            "letter-spacing": 1.4,
            fill: "#4DC8E0",
          },
          n.role,
        ),
      );
      g.appendChild(
        el(
          doc,
          "text",
          {
            x: n.cx,
            y: n.focal ? n.cy + 1 : n.cy + 3,
            "text-anchor": "middle",
            "font-family": "DejaVu Sans, sans-serif",
            "font-size": n.focal ? 14.5 : 12.5,
            "font-weight": 700,
            "letter-spacing": 0.8,
            fill: "#FFFFFF",
          },
          n.title,
        ),
      );
      g.appendChild(
        el(
          doc,
          "text",
          {
            x: n.cx,
            y: n.cy + 23,
            "text-anchor": "middle",
            "font-family": "DejaVu Sans Mono, monospace",
            "font-size": n.focal ? 14 : 12.5,
            "font-weight": 700,
            fill: "#70E8FF",
          },
          n.metric,
        ),
      );
      if (n.subMetric) {
        g.appendChild(
          el(
            doc,
            "text",
            {
              x: n.cx,
              y: n.cy + 40,
              "text-anchor": "middle",
              "font-family": "DejaVu Sans Mono, monospace",
              "font-size": 10,
              "font-weight": 700,
              fill: "#4DC8E0",
            },
            n.subMetric,
          ),
        );
      }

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
    ctx.save();
    ctx.strokeStyle = state.model.verdict.allowed
      ? "rgba(77, 200, 224, 0.62)"
      : "rgba(255, 59, 78, 0.78)";
    ctx.lineWidth = 1.5;
    ctx.setLineDash([8, 6]);
    ctx.beginPath();
    ctx.ellipse(cb.cx, cb.cy, cb.rx, cb.ry, 0, 0, Math.PI * 2);
    ctx.stroke();
    ctx.restore();

    for (const lk of state.model.links) {
      const a = findPin(state.model, lk.from[0], lk.from[1]);
      const b = findPin(state.model, lk.to[0], lk.to[1]);
      if (!a || !b) continue;
      ctx.save();
      ctx.strokeStyle = !state.model.verdict.allowed
        ? "#FF3B4E"
        : lk.kind === "stream"
          ? "#FFFFFF"
          : "#70E8FF";
      ctx.lineWidth = lk.kind === "cap" ? 2.4 : 2;
      if (lk.kind === "stream") ctx.setLineDash([6, 5]);
      ctx.beginPath();
      ctx.moveTo(a.px, a.py);
      ctx.bezierCurveTo(lk.c1[0], lk.c1[1], lk.c2[0], lk.c2[1], b.px, b.py);
      ctx.stroke();
      ctx.restore();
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

  /**
   * @param {string} text
   */
  function loadDocumentText(text) {
    try {
      const parsed = parseVisualGapDocument(text);
      state.model = parsed;
      state.selectedId = parsed.nodes[0] ? parsed.nodes[0].id : "";
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      state.model = {
        ...DEFAULT_MODEL,
        verdict: {
          allowed: false,
          label: "DENY: " + msg.toUpperCase().slice(0, 48),
          reasons: [msg],
        },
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
    if (fileInput) {
      fileInput.addEventListener("change", () => {
        const f = fileInput.files?.[0];
        if (!f) return;
        const scope = /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (globalThis));
        const ReaderCtor = /** @type {DomFileReaderCtor | undefined} */ (scope["FileReader"]);
        if (typeof ReaderCtor !== "function") return;
        const reader = new ReaderCtor();
        reader.onload = () => {
          loadDocumentText(typeof reader.result === "string" ? reader.result : "");
        };
        reader.readAsText(f);
      });
    }

    updateSidebar();
    renderActive();
  }

  /** @type {InspectorApi} */
  const api = {
    parseVisualGapDocument,
    loadDocumentText,
    DEFAULT_MODEL,
  };

  /** @type {Record<string, unknown>} */
  const scope = /** @type {Record<string, unknown>} */ (/** @type {unknown} */ (globalThis));
  scope["AepVisualGapInspector"] = api;

  const doc = getDoc();
  if (doc) {
    if (doc.readyState === "loading") {
      doc.addEventListener("DOMContentLoaded", init);
    } else {
      init();
    }
  }
})();
